use crate::emit_helpers::{
    as_str_ref, as_str_slice, build_importmap_html, emit_for_lines_header, emit_image_tag, emit_sanitized_bytes,
    loop_meta_bool_expr, loop_meta_str_expr, rust_byte_slice_lit,
};
use crate::emit_tags::{emit_block_tag_close, emit_block_tag_open, emit_signed_helper, estimate_block_tag_bytes, scan_loop_meta_usage_full};
use crate::emit_actionview::{build_cache_key_expr, emit_cache_wrapper, emit_turbo_frame_close, emit_turbo_frame_open, emit_turbo_stream_from, emit_view_helper};
use crate::emit_form::emit_form_field;
use crate::emit_locales::{emit_localize_call_bytes, emit_translate_call_bytes};
use crate::emit_slots::{collect_slots_ast, partial_has_content_for};
use crate::ir::{nodes_have_csrf, nodes_have_localize, nodes_have_translate, sanitize_ident, AttrSegment, BlockTagAttr, BlockTagKind, HtmlIr, TagAttrValue, TemplateNode, ViewSpec};
use crate::template_block_tags::signed_helper_var;
use crate::locales::resolve_translation_key;
use crate::template::{collect_referenced_vars, is_literal_arg, split_parent_prefix, unquote_literal, var_root};
use r2r_core::types::{ScalarType, Type};
use std::collections::{BTreeMap, BTreeSet};

/// Compile-time analysis metadata for a view with a single linear top-level `{% for %}` loop
/// eligible for single-buffer zero-allocation row streaming.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinearStreamLoop {
    pub view_name: String,
    pub fn_ident: String,
    pub list_var: String,
    pub item_var: String,
    /// Non-list scalar locals needed by prefix/suffix/item (in deterministic order).
    pub scalar_locals: Vec<String>,
    /// Sorted deduplicated dotted field paths accessed on `item_var`, or empty for bare `{{ item }}`.
    pub item_fields: Vec<String>,
    pub static_bytes_est: usize,
    pub per_item_bytes_est: usize,
}

struct AnalyzedStream {
    meta: LinearStreamLoop,
    prefix: Vec<TemplateNode>,
    body: Vec<TemplateNode>,
    suffix: Vec<TemplateNode>,
}

fn push_flat(out: &mut Vec<TemplateNode>, node: TemplateNode) {
    if let TemplateNode::Literal(text) = node {
        if text.is_empty() { return; }
        if let Some(TemplateNode::Literal(prev)) = out.last_mut() { prev.push_str(&text); }
        else { out.push(TemplateNode::Literal(text)); }
    } else { out.push(node); }
}

fn flatten_pair(
    a: &[TemplateNode], b: &[TemplateNode], yield_nodes: Option<&[TemplateNode]>,
    slots: &BTreeMap<String, Vec<TemplateNode>>, scope: (&str, &str), yield_scope: Option<(&str, &str)>, in_for: bool,
) -> (Vec<TemplateNode>, Vec<TemplateNode>) {
    let (mut t, mut e) = (Vec::new(), Vec::new());
    flatten_nodes(a, yield_nodes, slots, scope, yield_scope, in_for, &mut t);
    flatten_nodes(b, yield_nodes, slots, scope, yield_scope, in_for, &mut e);
    (t, e)
}

fn flatten_nodes(
    nodes: &[TemplateNode], yield_nodes: Option<&[TemplateNode]>, slots: &BTreeMap<String, Vec<TemplateNode>>,
    scope: (&str, &str), yield_scope: Option<(&str, &str)>, in_for: bool, out: &mut Vec<TemplateNode>,
) {
    for node in nodes {
        match node {
            TemplateNode::Yield { .. } if !in_for => if let Some(inner) = yield_nodes { flatten_nodes(inner, None, slots, yield_scope.unwrap_or(scope), None, false, out); },
            TemplateNode::YieldSlot { slot, .. } if !in_for => if let Some(s) = slots.get(slot) { flatten_nodes(s, None, slots, yield_scope.unwrap_or(scope), None, false, out); },
            TemplateNode::ContentFor { .. } if !in_for => {}
            TemplateNode::If { cond, empty_check, then_branch, else_branch, line } => {
                let (t, e) = flatten_pair(then_branch, else_branch, yield_nodes, slots, scope, yield_scope, in_for);
                push_flat(out, TemplateNode::If { cond: cond.clone(), empty_check: *empty_check, then_branch: t, else_branch: e, line: *line });
            }
            TemplateNode::IfEq { var, literal, negated, rhs_is_var, then_branch, else_branch, line } => {
                let (t, e) = flatten_pair(then_branch, else_branch, yield_nodes, slots, scope, yield_scope, in_for);
                push_flat(out, TemplateNode::IfEq { var: var.clone(), literal: literal.clone(), negated: *negated, rhs_is_var: *rhs_is_var, then_branch: t, else_branch: e, line: *line });
            }
            TemplateNode::IfSound { var, profile, then_branch, else_branch, line } => {
                let (t, e) = flatten_pair(then_branch, else_branch, yield_nodes, slots, scope, yield_scope, in_for);
                push_flat(out, TemplateNode::IfSound { var: var.clone(), profile: profile.clone(), then_branch: t, else_branch: e, line: *line });
            }
            TemplateNode::IfAllEmoji { var, then_branch, else_branch, line } => {
                let (t, e) = flatten_pair(then_branch, else_branch, yield_nodes, slots, scope, yield_scope, in_for);
                push_flat(out, TemplateNode::IfAllEmoji { var: var.clone(), then_branch: t, else_branch: e, line: *line });
            }
            TemplateNode::For { item, list, body, line } => {
                let mut b = Vec::new();
                flatten_nodes(body, yield_nodes, slots, scope, yield_scope, true, &mut b);
                push_flat(out, TemplateNode::For { item: item.clone(), list: list.clone(), body: b, line: *line });
            }
            TemplateNode::Translate { key, args, line } => {
                push_flat(out, TemplateNode::Translate { key: resolve_translation_key(scope.0, scope.1, key), args: args.clone(), line: *line });
            }
            TemplateNode::BlockTag { kind, path, attrs, method, multipart, accept_charset, form_ctx, body, line } => {
                let mut b = Vec::new();
                flatten_nodes(body, yield_nodes, slots, scope, yield_scope, in_for, &mut b);
                push_flat(out, TemplateNode::BlockTag { kind: *kind, path: path.clone(), attrs: attrs.clone(), method: method.clone(), multipart: *multipart, accept_charset: accept_charset.clone(), form_ctx: form_ctx.clone(), body: b, line: *line });
            }
            TemplateNode::TurboFrameTag { id_expr, id_is_dom_id, dom_id_prefix, attrs, body, line } => {
                let mut b = Vec::new(); flatten_nodes(body, yield_nodes, slots, scope, yield_scope, in_for, &mut b);
                push_flat(out, TemplateNode::TurboFrameTag { id_expr: id_expr.clone(), id_is_dom_id: *id_is_dom_id, dom_id_prefix: dom_id_prefix.clone(), attrs: attrs.clone(), body: b, line: *line });
            }
            TemplateNode::CacheBlock { key, expires_in, skip_digest, body, line } => {
                let mut b = Vec::new(); flatten_nodes(body, yield_nodes, slots, scope, yield_scope, in_for, &mut b);
                push_flat(out, TemplateNode::CacheBlock { key: key.clone(), expires_in: *expires_in, skip_digest: *skip_digest, body: b, line: *line });
            }
            other => push_flat(out, other.clone()),
        }
    }
}

fn flatten_view(ir: &HtmlIr, view: &ViewSpec) -> Vec<TemplateNode> {
    let mut slots = BTreeMap::new();
    collect_slots_ast(ir, &view.nodes, &mut slots);
    let mut out = Vec::new();
    match ir.resolved_layout(view) {
        Some(layout) => flatten_nodes(&layout.nodes, Some(&view.nodes), &slots, ("layout", &layout.name), Some(("view", &view.name)), false, &mut out),
        None => flatten_nodes(&view.nodes, None, &slots, ("view", &view.name), None, false, &mut out),
    }
    out
}

fn visit_node_vars<F: FnMut(&str, &[String])>(nodes: &[TemplateNode], stack: &[String], f: &mut F) {
    for node in nodes {
        match node {
            TemplateNode::ContentFor { body, .. } => visit_node_vars(body, stack, f),
            TemplateNode::EscapedVar { name, .. } | TemplateNode::RawVar { name, .. }
            | TemplateNode::SanitizedVar { name, .. } => f(name, stack),
            TemplateNode::SanitizedProfileVar { name, host_var, mentions_var, .. }
            | TemplateNode::EditableProfileVar { name, host_var, mentions_var, .. } => {
                f(name, stack);
                if let Some(h) = host_var { f(h, stack); }
                if let Some(m) = mentions_var { f(m, stack); }
            }
            TemplateNode::ImageTag { attrs, .. } => {
                for a in attrs { if let TagAttrValue::Var(v) = &a.value { f(v, stack); } }
            }
            TemplateNode::If { cond, then_branch, else_branch, .. } => {
                f(cond, stack);
                visit_node_vars(then_branch, stack, f);
                visit_node_vars(else_branch, stack, f);
            }
            TemplateNode::IfEq { var, literal, rhs_is_var, then_branch, else_branch, .. } => {
                f(var, stack);
                if *rhs_is_var { f(literal, stack); }
                visit_node_vars(then_branch, stack, f);
                visit_node_vars(else_branch, stack, f);
            }
            TemplateNode::IfSound { var, then_branch, else_branch, .. }
            | TemplateNode::IfAllEmoji { var, then_branch, else_branch, .. } => {
                f(var, stack);
                visit_node_vars(then_branch, stack, f);
                visit_node_vars(else_branch, stack, f);
            }
            TemplateNode::For { item, list, body, .. } => {
                f(list, stack);
                let mut next = stack.to_vec();
                next.push(item.clone());
                visit_node_vars(body, &next, f);
            }
            TemplateNode::PartialCall { args, .. } | TemplateNode::Translate { args, .. } => {
                for (_, val) in args { if !is_literal_arg(val) { f(val, stack); } }
            }
            TemplateNode::SignedHelper { kind, .. } => if let Some(v) = signed_helper_var(kind) { f(v, stack); },
            TemplateNode::BlockTag { kind, path, attrs, form_ctx, body, .. } => {
                if let Some(fc) = form_ctx { if let Some(m) = &fc.model { f(m, stack); } if let Some(e) = &fc.errors_var { f(e, stack); } }
                if !(*kind == BlockTagKind::FormWith && attrs.iter().any(|a| matches!(a, BlockTagAttr::Static { name, .. } if name == "action"))) { for s in path { if let AttrSegment::Expr(n) = s { visit_node_vars(std::slice::from_ref(n), stack, f); } } }
                for a in attrs { if let BlockTagAttr::Static { segments, .. } = a { for s in segments { if let AttrSegment::Expr(n) = s { visit_node_vars(std::slice::from_ref(n), stack, f); } } } }
                visit_node_vars(body, stack, f);
            }
            TemplateNode::TurboFrameTag { attrs, body, .. } => { crate::template_actionview::visit_actionview_stream_vars(node, |v| f(v, stack)); for a in attrs { if let BlockTagAttr::Static { segments, .. } = a { for s in segments { if let AttrSegment::Expr(n) = s { visit_node_vars(std::slice::from_ref(n), stack, f); } } } } visit_node_vars(body, stack, f); }
            TemplateNode::FormField { attrs, .. } => { crate::template_actionview::visit_actionview_stream_vars(node, |v| f(v, stack)); for a in attrs { if let BlockTagAttr::Static { segments, .. } = a { for s in segments { if let AttrSegment::Expr(n) = s { visit_node_vars(std::slice::from_ref(n), stack, f); } } } } }
            TemplateNode::CacheBlock { body, .. } => { crate::template_actionview::visit_actionview_stream_vars(node, |v| f(v, stack)); visit_node_vars(body, stack, f); }
            TemplateNode::ViewHelper { .. } | TemplateNode::Localize { .. } | TemplateNode::TurboStreamFrom { .. } => crate::template_actionview::visit_actionview_stream_vars(node, |v| f(v, stack)),
            _ => {}
        }
    }
}

fn count_free_var_refs(nodes: &[TemplateNode], target: &str) -> usize {
    let mut count = 0usize;
    visit_node_vars(nodes, &[], &mut |expr, stack| {
        if expr.starts_with("loop.") { return; }
        let (climb, rest) = split_parent_prefix(expr);
        let r = rest.split('.').next().unwrap_or(rest);
        let visible = stack.len().saturating_sub(climb);
        if !stack[..visible].iter().any(|b| b == r) && r == target { count += 1; }
    });
    count
}

fn contains_forbidden_in_body(ir: &HtmlIr, nodes: &[TemplateNode], list_var: &str, top_level: bool) -> bool {
    if top_level && scan_loop_meta_usage_full(nodes).any() { return true; }
    nodes.iter().any(|node| match node {
        TemplateNode::Yield { .. } | TemplateNode::YieldSlot { .. } | TemplateNode::ContentFor { .. } => true,
        TemplateNode::PartialCall { name, .. } => partial_has_content_for(ir, name),
        TemplateNode::For { list, body, .. } => var_root(list) == list_var || contains_forbidden_in_body(ir, body, list_var, false),
        TemplateNode::BlockTag { body, .. } | TemplateNode::TurboFrameTag { body, .. } | TemplateNode::CacheBlock { body, .. } => contains_forbidden_in_body(ir, body, list_var, false),
        TemplateNode::If { then_branch, else_branch, .. } | TemplateNode::IfEq { then_branch, else_branch, .. }
        | TemplateNode::IfSound { then_branch, else_branch, .. } | TemplateNode::IfAllEmoji { then_branch, else_branch, .. } => {
            contains_forbidden_in_body(ir, then_branch, list_var, false) || contains_forbidden_in_body(ir, else_branch, list_var, false)
        }
        _ => false,
    })
}

#[derive(Default)]
struct AccessScan {
    uses_bare_item: bool,
    item_fields: BTreeSet<String>,
    has_other_dotted: bool,
}

fn scan_accesses(nodes: &[TemplateNode], item_var: Option<&str>, scan: &mut AccessScan) {
    visit_node_vars(nodes, &[], &mut |expr, nested_stack| {
        if expr.starts_with("loop.") { return; }
        let (climb, rest) = split_parent_prefix(expr);
        if climb > nested_stack.len() {
            if rest.contains('.') { scan.has_other_dotted = true; }
            return;
        }
        let visible = nested_stack.len() - climb;
        let root = rest.split('.').next().unwrap_or(rest);
        if nested_stack[..visible].iter().any(|s| s == root) {
            if rest.contains('.') { scan.has_other_dotted = true; }
            return;
        }
        if let Some((r, field)) = rest.split_once('.') {
            if item_var == Some(r) { scan.item_fields.insert(field.to_string()); }
            else { scan.has_other_dotted = true; }
        } else if item_var == Some(rest) {
            scan.uses_bare_item = true;
        }
    });
}

fn estimate_bytes(nodes: &[TemplateNode], dynamic_est: usize) -> usize {
    let mut total = 0usize;
    for node in nodes {
        match node {
            TemplateNode::Literal(s) => total += s.len(),
            TemplateNode::EscapedVar { .. } | TemplateNode::RawVar { .. } | TemplateNode::SanitizedVar { .. }
            | TemplateNode::SanitizedProfileVar { .. } | TemplateNode::EditableProfileVar { .. }
            | TemplateNode::AssetPath { .. } | TemplateNode::ImageTag { .. } | TemplateNode::ImportmapTags { .. }
            | TemplateNode::Translate { .. } | TemplateNode::Localize { .. } | TemplateNode::CsrfToken { .. } | TemplateNode::PartialCall { .. } | TemplateNode::SignedHelper { .. } | TemplateNode::FormField { .. } | TemplateNode::ViewHelper { .. } | TemplateNode::TurboStreamFrom { .. } => total += dynamic_est,
            TemplateNode::TurboFrameTag { body, .. } | TemplateNode::CacheBlock { body, .. } => total += 32 + estimate_bytes(body, dynamic_est),
            TemplateNode::BlockTag { kind, path, attrs, body, .. } => total += estimate_block_tag_bytes(*kind, path, attrs) + estimate_bytes(body, dynamic_est),
            TemplateNode::If { then_branch, else_branch, .. } | TemplateNode::IfEq { then_branch, else_branch, .. }
            | TemplateNode::IfSound { then_branch, else_branch, .. } | TemplateNode::IfAllEmoji { then_branch, else_branch, .. } => {
                total += estimate_bytes(then_branch, dynamic_est).max(estimate_bytes(else_branch, dynamic_est));
            }
            TemplateNode::For { body, .. } if dynamic_est > 0 => total += estimate_bytes(body, dynamic_est),
            _ => {}
        }
    }
    total
}

fn analyze_view_stream(ir: &HtmlIr, view: &ViewSpec) -> Option<AnalyzedStream> {
    let flattened = flatten_view(ir, view);
    let for_indices: Vec<usize> = flattened.iter().enumerate().filter_map(|(i, n)| matches!(n, TemplateNode::For { .. }).then_some(i)).collect();
    if for_indices.len() != 1 { return None; }
    let for_idx = for_indices[0];
    let TemplateNode::For { item, list, body, .. } = &flattened[for_idx] else { return None; };
    if list.contains('.') || count_free_var_refs(&flattened, list) != 1 || contains_forbidden_in_body(ir, body, list, true) { return None; }
    let (prefix, suffix) = (flattened[..for_idx].to_vec(), flattened[for_idx + 1..].to_vec());
    let mut scan = AccessScan::default();
    scan_accesses(&prefix, None, &mut scan);
    scan_accesses(&suffix, None, &mut scan);
    scan_accesses(body, Some(item.as_str()), &mut scan);
    if scan.has_other_dotted || (scan.uses_bare_item && !scan.item_fields.is_empty()) { return None; }
    let mut scalar_set = collect_referenced_vars(&flattened);
    scalar_set.remove(list);
    if nodes_have_translate(&flattened) || nodes_have_localize(&flattened) { scalar_set.insert("__locale".to_string()); }
    if nodes_have_csrf(&flattened) { scalar_set.insert("__csrf_token".to_string()); }
    let scalar_locals: Vec<String> = scalar_set.into_iter().collect();
    let item_fields: Vec<String> = scan.item_fields.into_iter().collect();
    let mut param_names: BTreeSet<String> = scalar_locals.iter().cloned().collect();
    if item_fields.is_empty() {
        if !param_names.insert("item".to_string()) { return None; }
    } else {
        for f in &item_fields { if !param_names.insert(format!("item_{}", sanitize_ident(f))) { return None; } }
    }
    let meta = LinearStreamLoop {
        view_name: view.name.clone(), fn_ident: sanitize_ident(&view.name), list_var: list.clone(), item_var: item.clone(),
        scalar_locals, item_fields, static_bytes_est: estimate_bytes(&prefix, 0) + estimate_bytes(&suffix, 0), per_item_bytes_est: estimate_bytes(body, 64),
    };
    Some(AnalyzedStream { meta, prefix, body: body.clone(), suffix })
}

/// Analyzes every view in `ir` for single-pass linear loop streaming eligibility.
pub fn analyze_linear_stream_loops(ir: &HtmlIr) -> Vec<LinearStreamLoop> {
    ir.views.iter().filter_map(|v| analyze_view_stream(ir, v).map(|a| a.meta)).collect()
}

struct StreamEmitCtx<'a> {
    ir: &'a HtmlIr,
    out_var: &'a str,
    scalar_locals: &'a [String],
    item_var: Option<&'a str>,
    item_fields: &'a [String],
    has_locale_local: bool,
    has_csrf_local: bool,
}

fn resolve_stream_var(raw: &str, ctx: &StreamEmitCtx<'_>, nested_loops: &[(String, String)], used: &mut BTreeSet<String>) -> (String, bool) {
    if raw.starts_with("loop.") {
        return loop_meta_str_expr(raw, nested_loops.len().saturating_sub(1)).unwrap_or_else(|| ("\"\"".into(), false));
    }
    let (climb, rest) = split_parent_prefix(raw);
    if climb <= nested_loops.len() {
        let visible = nested_loops.len() - climb;
        for (item, rust_ident) in nested_loops[..visible].iter().rev() {
            if item == rest { used.insert(rust_ident.clone()); return (rust_ident.clone(), false); }
        }
        if let Some(ivar) = ctx.item_var {
            if rest == ivar { used.insert("item".to_string()); return ("item".to_string(), false); }
            if let Some(field) = rest.strip_prefix(ivar).and_then(|r| r.strip_prefix('.')) {
                if ctx.item_fields.iter().any(|f| f == field) {
                    let pname = format!("item_{}", sanitize_ident(field));
                    used.insert(pname.clone());
                    return (pname, false);
                }
            }
        }
    }
    used.insert(rest.to_string());
    (rest.to_string(), false)
}

#[allow(clippy::too_many_arguments)]
fn emit_stream_partial_call(
    name: &str, args: &[(String, String)], ctx: &StreamEmitCtx<'_>, nested_loops: &[(String, String)],
    pad: &str, lines: &mut Vec<String>, used: &mut BTreeSet<String>, wrote_out: &mut bool,
) {
    let Some(partial) = ctx.ir.find_partial(name) else { return; };
    let pident = sanitize_ident(name);
    *wrote_out = true;
    if partial.locals.iter().all(|l| matches!(l.ty, Type::Scalar(_))) && !nodes_have_translate(&partial.nodes) && !nodes_have_csrf(&partial.nodes) {
        let call_args: Vec<String> = partial.locals.iter().map(|p| {
            let raw = args.iter().find(|(k, _)| k == &p.name).map(|(_, v)| v.as_str()).unwrap_or("\"\"");
            if is_literal_arg(raw) {
                match unquote_literal(raw) {
                    Some(u) if p.ty == Type::string() => format!("{u:?}"),
                    Some(u) if p.ty == Type::bool() => format!("{}", !u.is_empty()),
                    Some(u) => format!("{u:?}.parse().unwrap_or_default()"),
                    None => raw.trim().to_string(),
                }
            } else {
                let (expr, owned) = resolve_stream_var(raw, ctx, nested_loops, used);
                let arg = as_str_ref(expr, owned);
                match p.ty {
                    Type::Scalar(ScalarType::String) => arg,
                    Type::Scalar(ScalarType::Bool) => format!("!({arg}).is_empty()"),
                    _ => format!("({arg}).parse().unwrap_or_default()"),
                }
            }
        }).collect();
        lines.push(format!("{pad}{}.push_bytes(partial_{pident}({}).as_bytes());", ctx.out_var, call_args.join(", ")));
    } else {
        let mut owned_binds = Vec::new();
        let mut entries = Vec::with_capacity(args.len() + 2);
        for (idx, (k, raw)) in args.iter().enumerate() {
            if is_literal_arg(raw) {
                let lit = unquote_literal(raw).unwrap_or_else(|| raw.trim().to_string());
                entries.push(format!("({k:?}, {lit:?})"));
            } else {
                let (expr, owned) = resolve_stream_var(raw, ctx, nested_loops, used);
                if owned {
                    owned_binds.push(format!("{pad}    let _p_arg_{idx} = {expr};"));
                    entries.push(format!("({k:?}, _p_arg_{idx}.as_str())"));
                } else {
                    entries.push(format!("({k:?}, {expr})"));
                }
            }
        }
        if ctx.has_locale_local { used.insert("__locale".to_string()); entries.push("(\"__locale\", __locale)".to_string()); }
        if ctx.has_csrf_local { used.insert("__csrf_token".to_string()); entries.push("(\"__csrf_token\", __csrf_token)".to_string()); }
        lines.push(format!("{pad}{{"));
        lines.extend(owned_binds);
        lines.push(format!("{pad}    let _p_locals = SliceLocals(&[{}]);", entries.join(", ")));
        lines.push(format!("{pad}    {}.push_bytes(render_partial_map_{pident}(&_p_locals).as_bytes());", ctx.out_var));
        lines.push(format!("{pad}}}"));
    }
}

#[allow(clippy::too_many_arguments)]
fn emit_stream_if(
    cond: &str, then_b: &[TemplateNode], else_b: &[TemplateNode], ctx: &StreamEmitCtx<'_>,
    nested_loops: &[(String, String)], indent: usize, pad: &str, lines: &mut Vec<String>,
    used: &mut BTreeSet<String>, wrote_out: &mut bool,
) {
    lines.push(format!("{pad}if {cond} {{"));
    emit_stream_nodes(then_b, ctx, nested_loops, indent + 4, lines, used, wrote_out);
    if !else_b.is_empty() {
        lines.push(format!("{pad}}} else {{"));
        emit_stream_nodes(else_b, ctx, nested_loops, indent + 4, lines, used, wrote_out);
    }
    lines.push(format!("{pad}}}"));
}

#[allow(clippy::too_many_arguments)]
fn emit_stream_nodes(
    nodes: &[TemplateNode], ctx: &StreamEmitCtx<'_>, nested_loops: &[(String, String)],
    indent: usize, lines: &mut Vec<String>, used: &mut BTreeSet<String>, wrote_out: &mut bool,
) {
    let pad = " ".repeat(indent);
    for node in nodes {
        match node {
            TemplateNode::Literal(lit) if !lit.is_empty() => {
                *wrote_out = true;
                lines.push(format!("{pad}{}.push_bytes({});", ctx.out_var, rust_byte_slice_lit(lit)));
            }
            TemplateNode::EscapedVar { name, .. } => {
                let (expr, owned) = resolve_stream_var(name, ctx, nested_loops, used);
                *wrote_out = true;
                lines.push(format!("{pad}write_escaped_html_bytes({}, {});", ctx.out_var, as_str_ref(expr, owned)));
            }
            TemplateNode::RawVar { name, .. } => {
                let (expr, owned) = resolve_stream_var(name, ctx, nested_loops, used);
                *wrote_out = true;
                lines.push(format!("{pad}{}.push_bytes(({}).as_bytes());", ctx.out_var, as_str_ref(expr, owned)));
            }
            TemplateNode::SanitizedVar { name, .. } => {
                let (expr, owned) = resolve_stream_var(name, ctx, nested_loops, used);
                *wrote_out = true;
                emit_sanitized_bytes(ctx.ir.options.use_external_sanitizer, None, false, &as_str_ref(expr, owned), "\"\"", "\"\"", ctx.out_var, &pad, lines);
            }
            TemplateNode::SanitizedProfileVar { name, profile, host_var, mentions_var, .. }
            | TemplateNode::EditableProfileVar { name, profile, host_var, mentions_var, .. } => {
                let editable = matches!(node, TemplateNode::EditableProfileVar { .. });
                let (expr, owned) = resolve_stream_var(name, ctx, nested_loops, used);
                let ext = ctx.ir.options.use_external_sanitizer;
                let opt_ref = |ov: &Option<String>, u: &mut BTreeSet<String>| match ov {
                    Some(v) if ext => { let (e, o) = resolve_stream_var(v, ctx, nested_loops, u); as_str_ref(e, o) }
                    _ => "\"\"".to_string(),
                };
                let host_ref = opt_ref(host_var, used);
                let mentions_ref = opt_ref(mentions_var, used);
                *wrote_out = true;
                emit_sanitized_bytes(ext, Some(profile), editable, &as_str_ref(expr, owned), &host_ref, &mentions_ref, ctx.out_var, &pad, lines);
            }
            TemplateNode::AssetPath { logical, .. } => {
                *wrote_out = true;
                lines.push(format!("{pad}{}.push_bytes(asset_path_cow({logical:?}).as_bytes());", ctx.out_var));
            }
            TemplateNode::ImageTag { logical, attrs, .. } => {
                *wrote_out = true;
                emit_image_tag(logical, attrs, ctx.out_var, &pad, true, lines, |v| resolve_stream_var(v, ctx, nested_loops, used));
            }
            TemplateNode::ImportmapTags { .. } => {
                *wrote_out = true;
                lines.push(format!("{pad}{}.push_bytes({});", ctx.out_var, rust_byte_slice_lit(&build_importmap_html(&ctx.ir.options))));
            }
            TemplateNode::If { cond, empty_check, then_branch, else_branch, .. } => {
                let ce = if cond.starts_with("loop.") {
                    loop_meta_bool_expr(cond, nested_loops.len().saturating_sub(1)).unwrap_or_else(|| "false".into())
                } else {
                    let (e, _) = resolve_stream_var(cond, ctx, nested_loops, used);
                    if *empty_check { format!("{e}.is_empty()") } else { format!("!({e}.is_empty() || {e} == \"false\")") }
                };
                emit_stream_if(&ce, then_branch, else_branch, ctx, nested_loops, indent, &pad, lines, used, wrote_out);
            }
            TemplateNode::IfEq { var, literal, negated, rhs_is_var, then_branch, else_branch, .. } => {
                let (expr, owned) = resolve_stream_var(var, ctx, nested_loops, used);
                let lhs_s = as_str_slice(expr, owned);
                let rhs_s = if *rhs_is_var { let (re, ro) = resolve_stream_var(literal, ctx, nested_loops, used); as_str_slice(re, ro) } else { format!("{literal:?}") };
                let op = if *negated { "!=" } else { "==" };
                emit_stream_if(&format!("{lhs_s} {op} {rhs_s}"), then_branch, else_branch, ctx, nested_loops, indent, &pad, lines, used, wrote_out);
            }
            TemplateNode::IfSound { var, profile, then_branch, else_branch, .. } => {
                let ce = if ctx.ir.options.use_external_sanitizer {
                    let (e, o) = resolve_stream_var(var, ctx, nested_loops, used);
                    format!("crate::sanitizer::is_sound_profile_{}({})", sanitize_ident(profile), as_str_ref(e, o))
                } else { "false".to_string() };
                emit_stream_if(&ce, then_branch, else_branch, ctx, nested_loops, indent, &pad, lines, used, wrote_out);
            }
            TemplateNode::IfAllEmoji { var, then_branch, else_branch, .. } => {
                let (e, o) = resolve_stream_var(var, ctx, nested_loops, used);
                let arg = as_str_ref(e, o);
                let ce = if ctx.ir.options.use_external_sanitizer { format!("crate::sanitizer::is_all_emoji({arg})") } else { format!("is_all_emoji_html({arg})") };
                emit_stream_if(&ce, then_branch, else_branch, ctx, nested_loops, indent, &pad, lines, used, wrote_out);
            }
            TemplateNode::For { item, list, body, .. } => {
                let (list_expr, _) = resolve_stream_var(list, ctx, nested_loops, used);
                let depth = nested_loops.len();
                let shadows = ctx.item_var == Some(item.as_str()) || item == "item" || item == ctx.out_var || ctx.scalar_locals.iter().any(|s| s == item) || nested_loops.iter().any(|(it, _)| it == item);
                let rust_ident = if shadows { format!("_r2r_loop_{depth}_{item}") } else { item.clone() };
                let usage = scan_loop_meta_usage_full(body);
                let mut inner = nested_loops.to_vec();
                inner.push((item.clone(), rust_ident.clone()));
                let (mut body_lines, mut body_used) = (Vec::new(), BTreeSet::new());
                emit_stream_nodes(body, ctx, &inner, indent + 4, &mut body_lines, &mut body_used, wrote_out);
                let loop_var = if body_used.remove(&rust_ident) { rust_ident.as_str() } else { "_" };
                used.extend(body_used);
                emit_for_lines_header(&pad, &list_expr, loop_var, depth, usage, lines);
                lines.extend(body_lines);
                lines.push(format!("{pad}}}"));
            }
            TemplateNode::PartialCall { name, args, .. } => emit_stream_partial_call(name, args, ctx, nested_loops, &pad, lines, used, wrote_out),
            TemplateNode::Translate { key, args, .. } => {
                let (mut arg_exprs, mut count_i64) = (BTreeMap::new(), None);
                for (k, raw) in args {
                    let expr = if is_literal_arg(raw) { unquote_literal(raw).map_or_else(|| format!("{:?}", raw.trim()), |u| format!("{u:?}")) } else { let (e, o) = resolve_stream_var(raw, ctx, nested_loops, used); as_str_ref(e, o) };
                    if k == "count" { count_i64 = Some(if let Ok(n) = raw.trim().parse::<i64>() { format!("{n}i64") } else { format!("({expr}).trim().parse::<i64>().unwrap_or(0)") }); }
                    arg_exprs.insert(k.clone(), expr);
                }
                let loc_expr = if ctx.has_locale_local { used.insert("__locale".to_string()); "__locale_val" } else { "Locale::DEFAULT" };
                *wrote_out = true;
                lines.push(format!("{pad}{}", emit_translate_call_bytes(ctx.ir, key, ctx.out_var, loc_expr, &arg_exprs, count_i64.as_deref())));
            }
            TemplateNode::Localize { expr, format, .. } => {
                let val = if is_literal_arg(expr) { unquote_literal(expr).map_or_else(|| format!("{:?}", expr.trim()), |u| format!("{u:?}")) } else { let (e, o) = resolve_stream_var(expr, ctx, nested_loops, used); as_str_ref(e, o) };
                let loc_expr = if ctx.has_locale_local { used.insert("__locale".to_string()); "__locale_val" } else { "Locale::DEFAULT" };
                *wrote_out = true;
                lines.push(format!("{pad}{}", emit_localize_call_bytes(ctx.out_var, loc_expr, &val, format)));
            }
            TemplateNode::CsrfToken { .. } => if ctx.has_csrf_local { used.insert("__csrf_token".to_string()); *wrote_out = true; lines.push(format!("{pad}write_escaped_html_bytes({}, __csrf_token);", ctx.out_var)); },
            TemplateNode::SignedHelper { kind, .. } => { *wrote_out = true; emit_signed_helper(ctx.ir, kind, ctx.out_var, &pad, true, lines, |v, i| { let (e, o) = resolve_stream_var(v, ctx, nested_loops, used); if i { (format!("({e}).parse::<i64>().unwrap_or(0)"), false) } else { (e, o) } }); }
            TemplateNode::BlockTag { kind, path, attrs, method, multipart, accept_charset, form_ctx, body, .. } => {
                *wrote_out = true;
                let csrf = if form_ctx.is_some() && ctx.has_csrf_local { used.insert("__csrf_token".to_string()); Some("__csrf_token") } else { None };
                emit_block_tag_open(ctx.ir, *kind, path, attrs, method.as_deref(), *multipart, accept_charset.as_deref(), form_ctx.as_ref(), csrf, ctx.out_var, &pad, true, lines, |v, i| { let (e, o) = resolve_stream_var(v, ctx, nested_loops, used); if i { (format!("({e}).parse::<i64>().unwrap_or(0)"), false) } else { (e, o) } });
                emit_stream_nodes(body, ctx, nested_loops, indent, lines, used, wrote_out); emit_block_tag_close(*kind, ctx.out_var, &pad, true, lines);
            }
            TemplateNode::FormField { kind, field, scope: fscope, model, errors_var, arg, options, attrs, .. } => {
                *wrote_out = true;
                let ej = if let Some(v) = errors_var.as_deref().filter(|x| ctx.scalar_locals.iter().any(|s| s == x)) { used.insert(v.to_string()); v.to_string() } else { "\"\"".into() };
                emit_form_field(ctx.ir, *kind, field, fscope.as_deref(), model.as_deref(), &ej, arg.as_deref(), options, attrs, ctx.out_var, &pad, true, lines, |v, _| resolve_stream_var(v, ctx, nested_loops, used));
            }
            TemplateNode::ViewHelper { kind, args, kwargs, .. } => { *wrote_out = true; let dv = (*kind == crate::ir::ViewHelperKind::DomId && !is_literal_arg(&args[0])).then(|| { let (e, o) = resolve_stream_var(&format!("{}.id", args[0]), ctx, nested_loops, used); as_str_ref(e, o) }); emit_view_helper(*kind, args, kwargs, dv.as_deref(), ctx.out_var, &pad, true, lines, |v, _| resolve_stream_var(v, ctx, nested_loops, used)); }
            TemplateNode::TurboFrameTag { id_expr, id_is_dom_id, dom_id_prefix, attrs, body, .. } => {
                *wrote_out = true; let dv = (*id_is_dom_id && !is_literal_arg(id_expr)).then(|| { let (e, o) = resolve_stream_var(&format!("{id_expr}.id"), ctx, nested_loops, used); as_str_ref(e, o) }); emit_turbo_frame_open(ctx.ir, id_expr, *id_is_dom_id, dom_id_prefix.as_deref(), dv.as_deref(), attrs, ctx.out_var, &pad, true, lines, |v, _| resolve_stream_var(v, ctx, nested_loops, used));
                emit_stream_nodes(body, ctx, nested_loops, indent, lines, used, wrote_out); emit_turbo_frame_close(ctx.out_var, &pad, true, lines);
            }
            TemplateNode::TurboStreamFrom { channel, .. } => { *wrote_out = true; emit_turbo_stream_from(channel, ctx.out_var, &pad, true, lines, |v, _| resolve_stream_var(v, ctx, nested_loops, used)); }
            TemplateNode::CacheBlock { key, expires_in, skip_digest, body, .. } => {
                *wrote_out = true; let kexpr = build_cache_key_expr("stream", key, *skip_digest, body, |v, _| resolve_stream_var(v, ctx, nested_loops, used));
                let (mut cl, mut bw) = (Vec::new(), false);
                let cctx = StreamEmitCtx { out_var: "__cache_buf", ..*ctx };
                emit_stream_nodes(body, &cctx, nested_loops, indent + 8, &mut cl, used, &mut bw);
                emit_cache_wrapper(&kexpr, *expires_in, ctx.out_var, &pad, true, bw, cl, lines);
            }
            TemplateNode::Literal(_) | TemplateNode::Yield { .. } | TemplateNode::YieldSlot { .. }
            | TemplateNode::ContentFor { .. } | TemplateNode::Args { .. } => {}
        }
    }
}

fn emit_stream_fn(ir: &HtmlIr, fn_name: &str, scalar_locals: &[String], item_spec: Option<(&str, &[String])>, nodes: &[TemplateNode]) -> String {
    let base_out = if scalar_locals.iter().any(|s| s == "out") { "sink" } else { "out" };
    let has_locale_local = scalar_locals.iter().any(|s| s == "__locale");
    let has_csrf_local = scalar_locals.iter().any(|s| s == "__csrf_token");
    let ctx = StreamEmitCtx { ir, out_var: base_out, scalar_locals, item_var: item_spec.map(|(v, _)| v), item_fields: item_spec.map(|(_, f)| f).unwrap_or(&[]), has_locale_local, has_csrf_local };
    let (mut body_lines, mut used, mut wrote_out) = (Vec::new(), BTreeSet::new(), false);
    if has_locale_local && (nodes_have_translate(nodes) || nodes_have_localize(nodes)) {
        body_lines.push("    let __locale_val = Locale::from_str_opt(__locale).unwrap_or(Locale::DEFAULT);".to_string());
    }
    emit_stream_nodes(nodes, &ctx, &[], 4, &mut body_lines, &mut used, &mut wrote_out);
    let out_param = if wrote_out { base_out.to_string() } else { format!("_{base_out}") };
    let mut params = vec![format!("{out_param}: &mut impl HtmlByteSink")];
    for local in scalar_locals {
        let pname = if used.contains(local) { local.clone() } else { format!("_{local}") };
        params.push(format!("{pname}: &str"));
    }
    if let Some((_, fields)) = item_spec {
        if fields.is_empty() {
            params.push(format!("{}: &str", if used.contains("item") { "item" } else { "_item" }));
        } else {
            for field in fields {
                let raw = format!("item_{}", sanitize_ident(field));
                let pname = if used.contains(&raw) { raw } else { format!("_{raw}") };
                params.push(format!("{pname}: &str"));
            }
        }
    }
    let mut lines = Vec::with_capacity(body_lines.len() + 2);
    lines.push(format!("pub fn {fn_name}({}) {{", params.join(", ")));
    lines.extend(body_lines);
    lines.push("}".to_string());
    lines.join("\n")
}

/// Emits compile-time linear single-pass streaming helpers appended to `src/views.rs`.
pub fn emit_stream_views(ir: &HtmlIr) -> String {
    let mut out = String::new();
    for view in &ir.views {
        let Some(analyzed) = analyze_view_stream(ir, view) else { continue; };
        let m = &analyzed.meta;
        let upper = m.fn_ident.to_ascii_uppercase();
        let list_ident = sanitize_ident(&m.list_var);
        out.push_str(&format!("pub const STREAM_{upper}_STATIC_EST: usize = {};\n", m.static_bytes_est));
        out.push_str(&format!("pub const STREAM_{upper}_ITEM_EST: usize = {};\n\n", m.per_item_bytes_est));
        out.push_str(&emit_stream_fn(ir, &format!("write_{}_prefix", m.fn_ident), &m.scalar_locals, None, &analyzed.prefix));
        out.push_str("\n\n");
        out.push_str(&emit_stream_fn(ir, &format!("write_{}_item_{list_ident}", m.fn_ident), &m.scalar_locals, Some((&m.item_var, &m.item_fields)), &analyzed.body));
        out.push_str("\n\n");
        out.push_str(&emit_stream_fn(ir, &format!("write_{}_suffix", m.fn_ident), &m.scalar_locals, None, &analyzed.suffix));
        out.push_str("\n\n");
    }
    out
}
