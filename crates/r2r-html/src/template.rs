use crate::ir::TemplateNode;
use r2r_core::diagnostic::{CompileError, Diagnostic, Span};
use r2r_core::types::{is_rust_kw, is_snake};
use std::collections::{BTreeMap, BTreeSet};

fn tpl_err(path: &str, line: usize, code: &str, msg: impl Into<String>) -> CompileError {
    let span = Span { line, col: 1, end_line: line, end_col: 1 };
    CompileError::from_diagnostic(Diagnostic::at(path, span, code, msg))
}

fn count_newlines(s: &str) -> usize {
    s.bytes().filter(|&b| b == b'\n').count()
}

fn is_valid_var_ident(s: &str) -> bool {
    is_snake(s) && !is_rust_kw(s)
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
    let quote = if s.starts_with('"') && s.ends_with('"') && s.len() >= 2 {
        '"'
    } else if s.starts_with('\'') && s.ends_with('\'') && s.len() >= 2 {
        '\''
    } else {
        return None;
    };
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
        } else if c == quote {
            return None;
        } else {
            out.push(c);
        }
    }
    Some(out)
}

enum BlockFrame {
    If { cond: String, line: usize, then_branch: Vec<TemplateNode>, else_branch: Vec<TemplateNode>, in_else: bool },
    IfEq {
        var: String,
        literal: String,
        negated: bool,
        line: usize,
        then_branch: Vec<TemplateNode>,
        else_branch: Vec<TemplateNode>,
        in_else: bool,
    },
    For { item: String, list: String, line: usize, body: Vec<TemplateNode> },
    ContentFor { slot: String, line: usize, body: Vec<TemplateNode> },
}

fn push_node(root: &mut Vec<TemplateNode>, stack: &mut [BlockFrame], node: TemplateNode) {
    let target = match stack.last_mut() {
        None => root,
        Some(BlockFrame::If { then_branch, else_branch, in_else, .. })
        | Some(BlockFrame::IfEq { then_branch, else_branch, in_else, .. }) => {
            if *in_else { else_branch } else { then_branch }
        }
        Some(BlockFrame::For { body, .. })
        | Some(BlockFrame::ContentFor { body, .. }) => body,
    };
    if let TemplateNode::Literal(text) = node {
        if text.is_empty() { return; }
        if let Some(TemplateNode::Literal(prev)) = target.last_mut() {
            prev.push_str(&text);
        } else {
            target.push(TemplateNode::Literal(text));
        }
    } else {
        target.push(node);
    }
}

fn split_args_csv(s: &str) -> Result<Vec<String>, &'static str> {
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

fn parse_partial_call(path: &str, tpl_name: &str, rest: &str, line: usize) -> Result<TemplateNode, CompileError> {
    let trimmed = rest.trim();
    if trimmed.is_empty() {
        return Err(tpl_err(path, line, "E-HTML-TEMPLATE", format!("missing partial name in render call in template `{tpl_name}`")));
    }
    let (raw_name, raw_args) = match trimmed.find(',') {
        Some(idx) => (trimmed[..idx].trim(), trimmed[idx + 1..].trim()),
        None => (trimmed, ""),
    };
    let partial_name = raw_name.strip_prefix(':').unwrap_or(raw_name).trim();
    if !is_valid_var_ident(partial_name) {
        return Err(tpl_err(path, line, "E-HTML-TEMPLATE", format!("invalid partial name `{raw_name}` in template `{tpl_name}`")));
    }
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
            if v.is_empty() || (!is_literal_arg(v) && !is_valid_var_ident(v)) {
                return Err(tpl_err(path, line, "E-HTML-TEMPLATE", format!("invalid partial argument value `{v}` for `{k}` in template `{tpl_name}`")));
            }
            args.push((k.to_string(), v.to_string()));
        }
    }
    Ok(TemplateNode::PartialCall { name: partial_name.to_string(), args, line })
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

fn parse_expr_node(path: &str, name: &str, inner: &str, line: usize) -> Result<TemplateNode, CompileError> {
    if inner.is_empty() {
        return Err(tpl_err(path, line, "E-HTML-TEMPLATE", format!("empty `{{{{ }}}}` expression in template `{name}`")));
    }
    if inner == "yield" {
        return Ok(TemplateNode::Yield { line });
    }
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
        if logical.is_empty()
            || logical.starts_with('/')
            || logical.contains('\\')
            || logical.split('/').any(|seg| seg == "..")
        {
            return Err(tpl_err(path, line, "E-HTML-TEMPLATE", format!("invalid `asset_path` `{logical}` in template `{name}`")));
        }
        return Ok(TemplateNode::AssetPath { logical, line });
    }
    if let Some(rest) = inner.strip_prefix("partial ") {
        return parse_partial_call(path, name, rest, line);
    }
    let parts: Vec<&str> = inner.split('|').collect();
    if parts.len() > 2 {
        return Err(tpl_err(path, line, "E-HTML-FILTER", format!("chained filters are not supported in `{{{{ {inner} }}}}` in template `{name}`")));
    }
    let var_name = parts[0].trim();
    if !is_valid_var_ident(var_name) {
        return Err(tpl_err(path, line, "E-HTML-TEMPLATE", format!("invalid template variable `{var_name}` in template `{name}`")));
    }
    match parts.get(1).map(|f| f.trim()) {
        None => Ok(TemplateNode::EscapedVar { name: var_name.to_string(), line }),
        Some("raw") => Ok(TemplateNode::RawVar { name: var_name.to_string(), line }),
        Some("sanitize") => Ok(TemplateNode::SanitizedVar { name: var_name.to_string(), line }),
        Some(other) => Err(tpl_err(
            path,
            line,
            "E-HTML-FILTER",
            format!("unknown template filter `{other}` in template `{name}`; supported filters are `raw` and `sanitize`"),
        )),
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
        let tag_start = pos + rel;
        let tag_line = line;
        let after = tag_start + 2;

        if is_expr {
            let Some(close_rel) = src[after..].find("}}") else {
                return Err(tpl_err(path, tag_line, "E-HTML-TEMPLATE", format!("unclosed `{{{{` expression tag in template `{name}`")));
            };
            let raw_inner = &src[after..after + close_rel];
            line += count_newlines(raw_inner);
            pos = after + close_rel + 2;
            let node = parse_expr_node(path, name, raw_inner.trim(), tag_line)?;
            push_node(&mut root, &mut stack, node);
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
                if let Some((lhs, rhs, negated)) = cond_raw
                    .split_once(" == ")
                    .map(|(l, r)| (l, r, false))
                    .or_else(|| cond_raw.split_once(" != ").map(|(l, r)| (l, r, true)))
                {
                    let var = lhs.trim();
                    let Some(literal) = unquote_literal(rhs.trim()) else {
                        return Err(tpl_err(path, tag_line, "E-HTML-TEMPLATE", format!("invalid `{{% if %}}` comparison literal `{}` in template `{name}`", rhs.trim())));
                    };
                    if !is_valid_var_ident(var) {
                        return Err(tpl_err(path, tag_line, "E-HTML-TEMPLATE", format!("invalid `{{% if %}}` condition `{var}` in template `{name}`")));
                    }
                    stack.push(BlockFrame::IfEq {
                        var: var.to_string(),
                        literal,
                        negated,
                        line: tag_line,
                        then_branch: Vec::new(),
                        else_branch: Vec::new(),
                        in_else: false,
                    });
                } else {
                    if !is_valid_var_ident(cond_raw) {
                        return Err(tpl_err(path, tag_line, "E-HTML-TEMPLATE", format!("invalid `{{% if %}}` condition `{cond_raw}` in template `{name}`")));
                    }
                    stack.push(BlockFrame::If { cond: cond_raw.to_string(), line: tag_line, then_branch: Vec::new(), else_branch: Vec::new(), in_else: false });
                }
            } else if inner == "else" {
                match stack.last_mut() {
                    Some(BlockFrame::If { in_else, .. } | BlockFrame::IfEq { in_else, .. }) if !*in_else => {
                        *in_else = true;
                    }
                    _ => return Err(tpl_err(path, tag_line, "E-HTML-TEMPLATE", format!("unexpected `{{% else %}}` without matching `{{% if %}}` in template `{name}`"))),
                }
            } else if inner == "endif" {
                match stack.pop() {
                    Some(BlockFrame::If { cond, line: open_line, then_branch, else_branch, .. }) => {
                        push_node(&mut root, &mut stack, TemplateNode::If { cond, then_branch, else_branch, line: open_line });
                    }
                    Some(BlockFrame::IfEq { var, literal, negated, line: open_line, then_branch, else_branch, .. }) => {
                        push_node(&mut root, &mut stack, TemplateNode::IfEq { var, literal, negated, then_branch, else_branch, line: open_line });
                    }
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
                    Some(BlockFrame::ContentFor { slot, line: open_line, body }) => {
                        push_node(&mut root, &mut stack, TemplateNode::ContentFor { slot, body, line: open_line });
                    }
                    _ => return Err(tpl_err(path, tag_line, "E-HTML-TEMPLATE", format!("unmatched `{{% endcontent_for %}}` in template `{name}`"))),
                }
            } else if let Some(rest) = inner.strip_prefix("for ") {
                let toks: Vec<&str> = rest.split_whitespace().collect();
                if toks.len() != 3 || toks[1] != "in" || !is_valid_var_ident(toks[0]) || !is_valid_var_ident(toks[2]) {
                    return Err(tpl_err(path, tag_line, "E-HTML-TEMPLATE", format!("expected `{{% for item in list %}}`, found `{{% {inner} %}}` in template `{name}`")));
                }
                stack.push(BlockFrame::For { item: toks[0].to_string(), list: toks[2].to_string(), line: tag_line, body: Vec::new() });
            } else if inner == "endfor" {
                match stack.pop() {
                    Some(BlockFrame::For { item, list, line: open_line, body }) => {
                        push_node(&mut root, &mut stack, TemplateNode::For { item, list, body, line: open_line });
                    }
                    _ => return Err(tpl_err(path, tag_line, "E-HTML-TEMPLATE", format!("unmatched `{{% endfor %}}` in template `{name}`"))),
                }
            } else if let Some(rest) = inner.strip_prefix("render ").or_else(|| inner.strip_prefix("partial ")) {
                let node = parse_partial_call(path, name, rest, tag_line)?;
                push_node(&mut root, &mut stack, node);
            } else {
                return Err(tpl_err(path, tag_line, "E-HTML-TEMPLATE", format!("unknown template tag `{{% {inner} %}}` in template `{name}`")));
            }
        }
    }

    if let Some(frame) = stack.pop() {
        let (kind, open_line) = match frame {
            BlockFrame::If { line, .. } | BlockFrame::IfEq { line, .. } => ("if", line),
            BlockFrame::For { line, .. } => ("for", line),
            BlockFrame::ContentFor { line, .. } => ("content_for", line),
        };
        return Err(tpl_err(path, open_line, "E-HTML-TEMPLATE", format!("unclosed `{{% {kind} %}}` block in template `{name}`")));
    }
    Ok(root)
}

fn collect_vars_inner(nodes: &[TemplateNode], bound: &BTreeSet<String>, out: &mut BTreeMap<String, usize>) {
    for node in nodes {
        match node {
            TemplateNode::Literal(_)
            | TemplateNode::Yield { .. }
            | TemplateNode::YieldSlot { .. }
            | TemplateNode::AssetPath { .. } => {}
            TemplateNode::ContentFor { body, .. } => {
                collect_vars_inner(body, bound, out);
            }
            TemplateNode::EscapedVar { name, line }
            | TemplateNode::RawVar { name, line }
            | TemplateNode::SanitizedVar { name, line } => {
                if !bound.contains(name) { out.entry(name.clone()).or_insert(*line); }
            }
            TemplateNode::If { cond, then_branch, else_branch, line } => {
                if !bound.contains(cond) { out.entry(cond.clone()).or_insert(*line); }
                collect_vars_inner(then_branch, bound, out);
                collect_vars_inner(else_branch, bound, out);
            }
            TemplateNode::IfEq { var, then_branch, else_branch, line, .. } => {
                if !bound.contains(var) { out.entry(var.clone()).or_insert(*line); }
                collect_vars_inner(then_branch, bound, out);
                collect_vars_inner(else_branch, bound, out);
            }
            TemplateNode::For { item, list, body, line } => {
                if !bound.contains(list) { out.entry(list.clone()).or_insert(*line); }
                let mut inner_bound = bound.clone();
                inner_bound.insert(item.clone());
                collect_vars_inner(body, &inner_bound, out);
            }
            TemplateNode::PartialCall { args, line, .. } => {
                for (_, val) in args {
                    if !is_literal_arg(val) && !bound.contains(val) {
                        out.entry(val.clone()).or_insert(*line);
                    }
                }
            }
        }
    }
}

/// Collects every free variable referenced by `nodes` (respecting `{% for %}` loop bindings).
pub fn collect_referenced_vars(nodes: &[TemplateNode]) -> BTreeSet<String> {
    let mut map = BTreeMap::new();
    collect_vars_inner(nodes, &BTreeSet::new(), &mut map);
    map.into_keys().collect()
}

/// Collects free variables along with the first template line number referencing each.
pub fn collect_referenced_var_lines(nodes: &[TemplateNode]) -> BTreeMap<String, usize> {
    let mut map = BTreeMap::new();
    collect_vars_inner(nodes, &BTreeSet::new(), &mut map);
    map
}

/// Collects variable names iterated as lists in `{% for item in list %}` loops.
pub fn collect_for_list_vars(nodes: &[TemplateNode]) -> BTreeSet<String> {
    fn walk(nodes: &[TemplateNode], bound: &BTreeSet<String>, out: &mut BTreeSet<String>) {
        for node in nodes {
            match node {
                TemplateNode::If { then_branch, else_branch, .. }
                | TemplateNode::IfEq { then_branch, else_branch, .. } => {
                    walk(then_branch, bound, out);
                    walk(else_branch, bound, out);
                }
                TemplateNode::ContentFor { body, .. } => walk(body, bound, out),
                TemplateNode::For { item, list, body, .. } => {
                    if !bound.contains(list) { out.insert(list.clone()); }
                    let mut next = bound.clone();
                    next.insert(item.clone());
                    walk(body, &next, out);
                }
                _ => {}
            }
        }
    }
    let mut out = BTreeSet::new();
    walk(nodes, &BTreeSet::new(), &mut out);
    out
}

/// Returns the line number of the first `{{ yield }}` node if any exists.
pub fn contains_yield(nodes: &[TemplateNode]) -> Option<usize> {
    for node in nodes {
        match node {
            TemplateNode::Yield { line } => return Some(*line),
            TemplateNode::If { then_branch, else_branch, .. }
            | TemplateNode::IfEq { then_branch, else_branch, .. } => {
                if let Some(l) = contains_yield(then_branch).or_else(|| contains_yield(else_branch)) {
                    return Some(l);
                }
            }
            TemplateNode::For { body, .. } | TemplateNode::ContentFor { body, .. } => {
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
                | TemplateNode::IfEq { then_branch, else_branch, .. } => {
                    walk(then_branch, out);
                    walk(else_branch, out);
                }
                TemplateNode::For { body, .. } | TemplateNode::ContentFor { body, .. } => walk(body, out),
                _ => {}
            }
        }
    }
    let mut out = Vec::new();
    walk(nodes, &mut out);
    out
}

/// Verifies exact equality between required template locals and provided render locals.
pub fn verify_render_locals(
    view_name: &str,
    required: &BTreeSet<String>,
    provided: &BTreeSet<String>,
) -> Result<(), String> {
    let missing: Vec<&str> = required.difference(provided).map(String::as_str).collect();
    if !missing.is_empty() {
        return Err(format!(
            "E-HTML-MISSING-LOCAL: view `{view_name}` is missing required local(s): {}",
            missing.join(", ")
        ));
    }
    let unused: Vec<&str> = provided.difference(required).map(String::as_str).collect();
    if !unused.is_empty() {
        return Err(format!(
            "E-HTML-UNUSED-LOCAL: view `{view_name}` declares unused local(s): {}",
            unused.join(", ")
        ));
    }
    Ok(())
}
