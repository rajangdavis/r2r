use crate::emit_helpers::{
    as_str_ref, build_importmap_html, emit_for_lines_header, emit_image_tag,
    emit_sanitized_string, loop_meta_bool_expr, loop_meta_str_expr,
};
use crate::emit_tags::{
    emit_block_tag_close, emit_block_tag_open, emit_signed_helper, estimate_block_tag_bytes,
    scan_loop_meta_usage_full,
};
use crate::emit_locales::emit_translate_call_string;
use crate::ir::{sanitize_ident, HtmlIr, LayoutSpec, PartialSpec, TemplateNode, ViewSpec};
use crate::locales::resolve_translation_key;
use crate::template::{is_literal_arg, split_parent_prefix, unquote_literal};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Copy, PartialEq, Eq)]
enum EmitMode {
    Layout,
    Partial,
    View { collect_slots: bool },
}

#[derive(Default)]
struct MapEmitState {
    lines: Vec<String>,
    wrote_target: bool,
    used_locals: bool,
    used_locale: bool,
    used_body: bool,
    used_slots: bool,
    wrote_slots: bool,
    used_bound: BTreeSet<String>,
}

fn static_literal_bytes(nodes: &[TemplateNode], skip_content_for: bool) -> usize {
    let mut total = 0usize;
    for node in nodes {
        match node {
            TemplateNode::Literal(lit) => total += lit.len(),
            TemplateNode::ContentFor { body, .. } if !skip_content_for => {
                total += static_literal_bytes(body, false);
            }
            TemplateNode::If { then_branch, else_branch, .. }
            | TemplateNode::IfEq { then_branch, else_branch, .. }
            | TemplateNode::IfSound { then_branch, else_branch, .. }
            | TemplateNode::IfAllEmoji { then_branch, else_branch, .. } => {
                total += static_literal_bytes(then_branch, skip_content_for)
                    .max(static_literal_bytes(else_branch, skip_content_for));
            }
            TemplateNode::BlockTag { kind, path, attrs, body, .. } => {
                total += estimate_block_tag_bytes(*kind, path, attrs) + static_literal_bytes(body, skip_content_for);
            }
            _ => {}
        }
    }
    total
}

fn string_init_expr(cap: usize) -> String {
    if cap > 0 { format!("String::with_capacity({cap})") } else { "String::new()".to_string() }
}

fn local_str_expr(name: &str, loops: &[(String, String)], state: &mut MapEmitState) -> (String, bool) {
    if name.starts_with("loop.") {
        let depth = loops.len().saturating_sub(1);
        return loop_meta_str_expr(name, depth).unwrap_or_else(|| ("\"\"".into(), false));
    }
    let (climb, rest) = split_parent_prefix(name);
    let visible = loops.len().saturating_sub(climb);
    for (item, rust_ident) in loops[..visible].iter().rev() {
        if item == rest {
            state.used_bound.insert(rust_ident.clone());
            return (rust_ident.clone(), false);
        }
    }
    state.used_locals = true;
    (format!("locals.get({rest:?}).map(String::as_str).unwrap_or(\"\")"), false)
}

#[allow(clippy::too_many_arguments)]
fn emit_map_nodes(
    ir: &HtmlIr,
    nodes: &[TemplateNode],
    mode: EmitMode,
    scope: (&str, &str),
    target: &str,
    loops: &[(String, String)],
    indent: usize,
    state: &mut MapEmitState,
) {
    let pad = " ".repeat(indent);
    for node in nodes {
        match node {
            TemplateNode::Literal(lit) => {
                if !lit.is_empty() {
                    state.wrote_target = true;
                    state.lines.push(format!("{pad}{target}.push_str({lit:?});"));
                }
            }
            TemplateNode::Args { .. } => {}
            TemplateNode::EscapedVar { name, .. } => {
                let (expr, owned) = local_str_expr(name, loops, state);
                state.wrote_target = true;
                state.lines.push(format!("{pad}write_escaped_html(&mut {target}, {});", as_str_ref(expr, owned)));
            }
            TemplateNode::RawVar { name, .. } => {
                let (expr, owned) = local_str_expr(name, loops, state);
                state.wrote_target = true;
                state.lines.push(format!("{pad}{target}.push_str({});", as_str_ref(expr, owned)));
            }
            TemplateNode::SanitizedVar { name, .. } => {
                let (expr, owned) = local_str_expr(name, loops, state);
                state.wrote_target = true;
                emit_sanitized_string(ir.options.use_external_sanitizer, None, false, &as_str_ref(expr, owned), "\"\"", "\"\"", target, &pad, &mut state.lines);
            }
            TemplateNode::SanitizedProfileVar { name, profile, host_var, mentions_var, .. }
            | TemplateNode::EditableProfileVar { name, profile, host_var, mentions_var, .. } => {
                let editable = matches!(node, TemplateNode::EditableProfileVar { .. });
                let (expr, owned) = local_str_expr(name, loops, state);
                let ext = ir.options.use_external_sanitizer;
                let host_ref = match host_var {
                    Some(h) if ext => { let (e, o) = local_str_expr(h, loops, state); as_str_ref(e, o) }
                    _ => "\"\"".to_string(),
                };
                let mentions_ref = match mentions_var {
                    Some(m) if ext => { let (e, o) = local_str_expr(m, loops, state); as_str_ref(e, o) }
                    _ => "\"\"".to_string(),
                };
                state.wrote_target = true;
                emit_sanitized_string(ext, Some(profile), editable, &as_str_ref(expr, owned), &host_ref, &mentions_ref, target, &pad, &mut state.lines);
            }
            TemplateNode::AssetPath { logical, .. } => {
                state.wrote_target = true;
                state.lines.push(format!("{pad}{target}.push_str(&asset_path({logical:?}));"));
            }
            TemplateNode::ImageTag { logical, attrs, .. } => {
                state.wrote_target = true;
                let mut tmp = Vec::new();
                emit_image_tag(logical, attrs, target, &pad, false, &mut tmp, |v| local_str_expr(v, loops, state));
                state.lines.extend(tmp);
            }
            TemplateNode::ImportmapTags { .. } => {
                state.wrote_target = true;
                let html = build_importmap_html(&ir.options);
                state.lines.push(format!("{pad}{target}.push_str({html:?});"));
            }
            TemplateNode::Yield { .. } => {
                if mode == EmitMode::Layout {
                    state.used_body = true;
                    state.wrote_target = true;
                    state.lines.push(format!("{pad}{target}.push_str(body);"));
                }
            }
            TemplateNode::YieldSlot { slot, .. } => {
                if mode == EmitMode::Layout {
                    state.used_slots = true;
                    state.wrote_target = true;
                    state.lines.push(format!("{pad}if let Some(_s) = slots.get({slot:?}) {{ {target}.push_str(_s); }}"));
                }
            }
            TemplateNode::ContentFor { slot, body, .. } => {
                if matches!(mode, EmitMode::View { collect_slots: true }) {
                    let mut slot_state = MapEmitState::default();
                    emit_map_nodes(ir, body, EmitMode::View { collect_slots: false }, scope, "_slot_buf", loops, indent + 4, &mut slot_state);
                    state.used_locals |= slot_state.used_locals;
                    state.used_locale |= slot_state.used_locale;
                    state.used_bound.extend(slot_state.used_bound);
                    state.wrote_slots = true;
                    let mut_kw = if slot_state.wrote_target { "mut " } else { "" };
                    let init = string_init_expr(static_literal_bytes(body, false));
                    state.lines.push(format!("{pad}{{"));
                    state.lines.push(format!("{pad}    let {mut_kw}_slot_buf = {init};"));
                    state.lines.extend(slot_state.lines);
                    state.lines.push(format!("{pad}    slots.insert({slot:?}, _slot_buf);"));
                    state.lines.push(format!("{pad}}}"));
                }
            }
            TemplateNode::If { cond, then_branch, else_branch, .. } => {
                let ce = if cond.starts_with("loop.") {
                    loop_meta_bool_expr(cond, loops.len().saturating_sub(1)).unwrap_or_else(|| "false".into())
                } else {
                    let (expr, _owned) = local_str_expr(cond, loops, state);
                    format!("!{expr}.is_empty()")
                };
                state.lines.push(format!("{pad}if {ce} {{"));
                emit_map_nodes(ir, then_branch, mode, scope, target, loops, indent + 4, state);
                if !else_branch.is_empty() {
                    state.lines.push(format!("{pad}}} else {{"));
                    emit_map_nodes(ir, else_branch, mode, scope, target, loops, indent + 4, state);
                }
                state.lines.push(format!("{pad}}}"));
            }
            TemplateNode::IfEq { var, literal, negated, then_branch, else_branch, .. } => {
                let (expr, owned) = local_str_expr(var, loops, state);
                let op = if *negated { "!=" } else { "==" };
                let cmp = if owned { format!("{expr}.as_str() {op} {literal:?}") } else { format!("{expr} {op} {literal:?}") };
                state.lines.push(format!("{pad}if {cmp} {{"));
                emit_map_nodes(ir, then_branch, mode, scope, target, loops, indent + 4, state);
                if !else_branch.is_empty() {
                    state.lines.push(format!("{pad}}} else {{"));
                    emit_map_nodes(ir, else_branch, mode, scope, target, loops, indent + 4, state);
                }
                state.lines.push(format!("{pad}}}"));
            }
            TemplateNode::IfSound { var, profile, then_branch, else_branch, .. } => {
                let cond = if ir.options.use_external_sanitizer {
                    let (expr, owned) = local_str_expr(var, loops, state);
                    format!("crate::sanitizer::is_sound_profile_{}({})", sanitize_ident(profile), as_str_ref(expr, owned))
                } else {
                    "false".to_string()
                };
                state.lines.push(format!("{pad}if {cond} {{"));
                emit_map_nodes(ir, then_branch, mode, scope, target, loops, indent + 4, state);
                if !else_branch.is_empty() {
                    state.lines.push(format!("{pad}}} else {{"));
                    emit_map_nodes(ir, else_branch, mode, scope, target, loops, indent + 4, state);
                }
                state.lines.push(format!("{pad}}}"));
            }
            TemplateNode::IfAllEmoji { var, then_branch, else_branch, .. } => {
                let (expr, owned) = local_str_expr(var, loops, state);
                let arg = as_str_ref(expr, owned);
                let cond = if ir.options.use_external_sanitizer {
                    format!("crate::sanitizer::is_all_emoji({arg})")
                } else {
                    format!("is_all_emoji_html({arg})")
                };
                state.lines.push(format!("{pad}if {cond} {{"));
                emit_map_nodes(ir, then_branch, mode, scope, target, loops, indent + 4, state);
                if !else_branch.is_empty() {
                    state.lines.push(format!("{pad}}} else {{"));
                    emit_map_nodes(ir, else_branch, mode, scope, target, loops, indent + 4, state);
                }
                state.lines.push(format!("{pad}}}"));
            }
            TemplateNode::For { item, list, body, .. } => {
                let (list_expr, _owned) = local_str_expr(list, loops, state);
                let depth = loops.len();
                let shadows = loops.iter().any(|(it, _)| it == item);
                let rust_ident = if shadows { format!("_r2r_loop_{depth}_{item}") } else { item.clone() };
                let usage = scan_loop_meta_usage_full(body);
                let mut inner = loops.to_vec();
                inner.push((item.clone(), rust_ident.clone()));
                let mut body_state = MapEmitState::default();
                emit_map_nodes(ir, body, mode, scope, target, &inner, indent + 4, &mut body_state);
                let loop_var = if body_state.used_bound.remove(&rust_ident) { rust_ident.as_str() } else { "_" };
                state.wrote_target |= body_state.wrote_target;
                state.used_locals |= body_state.used_locals;
                state.used_locale |= body_state.used_locale;
                state.used_body |= body_state.used_body;
                state.used_slots |= body_state.used_slots;
                state.wrote_slots |= body_state.wrote_slots;
                state.used_bound.extend(body_state.used_bound);
                emit_for_lines_header(&pad, &list_expr, loop_var, depth, usage, &mut state.lines);
                state.lines.extend(body_state.lines);
                state.lines.push(format!("{pad}}}"));
            }
            TemplateNode::PartialCall { name, args, .. } => {
                if ir.find_partial(name).is_some() {
                    let pident = sanitize_ident(name);
                    state.used_locals = true;
                    state.wrote_target = true;
                    if args.is_empty() {
                        state.lines.push(format!("{pad}{target}.push_str(&render_partial_map_{pident}(locals));"));
                    } else {
                        state.lines.push(format!("{pad}{{"));
                        state.lines.push(format!("{pad}    let mut _p_locals = locals.clone();"));
                        for (k, raw_v) in args {
                            let val_expr = if is_literal_arg(raw_v) {
                                match unquote_literal(raw_v) {
                                    Some(u) => format!("{u:?}.to_string()"),
                                    None => format!("{:?}.to_string()", raw_v.trim()),
                                }
                            } else {
                                let (e, owned) = local_str_expr(raw_v, loops, state);
                                if owned { e } else { format!("{e}.to_string()") }
                            };
                            state.lines.push(format!("{pad}    _p_locals.insert({k:?}, {val_expr});"));
                        }
                        state.lines.push(format!("{pad}    {target}.push_str(&render_partial_map_{pident}(&_p_locals));"));
                        state.lines.push(format!("{pad}}}"));
                    }
                }
            }
            TemplateNode::Translate { key, args, .. } => {
                let resolved = resolve_translation_key(scope.0, scope.1, key);
                let mut arg_exprs = BTreeMap::new();
                for (k, raw_v) in args {
                    let expr = if is_literal_arg(raw_v) {
                        match unquote_literal(raw_v) {
                            Some(u) => format!("{u:?}"),
                            None => format!("{:?}", raw_v.trim()),
                        }
                    } else {
                        let (e, owned) = local_str_expr(raw_v, loops, state);
                        as_str_ref(e, owned)
                    };
                    arg_exprs.insert(k.clone(), expr);
                }
                state.used_locale = true;
                state.used_locals = true;
                state.wrote_target = true;
                state.lines.push(format!("{pad}{}", emit_translate_call_string(ir, &resolved, target, "__locale", &arg_exprs)));
            }
            TemplateNode::CsrfToken { .. } => {
                state.used_locals = true;
                state.wrote_target = true;
                state.lines.push(format!("{pad}if let Some(__csrf) = locals.get(\"__csrf_token\") {{ write_escaped_html(&mut {target}, __csrf); }}"));
            }
            TemplateNode::SignedHelper { kind, .. } => {
                state.wrote_target = true;
                let mut tmp = Vec::new();
                emit_signed_helper(ir, kind, target, &pad, false, &mut tmp, |v, as_i64| { let (e, o) = local_str_expr(v, loops, state); if as_i64 { (format!("({e}).parse::<i64>().unwrap_or(0)"), false) } else { (e, o) } });
                state.lines.extend(tmp);
            }
            TemplateNode::BlockTag { kind, path, attrs, method, multipart, accept_charset, body, .. } => {
                state.wrote_target = true;
                let mut tmp = Vec::new();
                emit_block_tag_open(ir, *kind, path, attrs, method.as_deref(), *multipart, accept_charset.as_deref(), target, &pad, false, &mut tmp, |v, as_i64| { let (e, o) = local_str_expr(v, loops, state); if as_i64 { (format!("({e}).parse::<i64>().unwrap_or(0)"), false) } else { (e, o) } });
                state.lines.extend(tmp);
                emit_map_nodes(ir, body, mode, scope, target, loops, indent, state);
                emit_block_tag_close(*kind, target, &pad, false, &mut state.lines);
            }
        }
    }
}

fn emit_layout_fn(ir: &HtmlIr, layout: &LayoutSpec) -> String {
    let ident = sanitize_ident(&layout.name);
    let mut state = MapEmitState::default();
    emit_map_nodes(ir, &layout.nodes, EmitMode::Layout, ("layout", &layout.name), "out", &[], 4, &mut state);
    let body_param = if state.used_body { "body" } else { "_body" };
    let slots_param = if state.used_slots { "slots" } else { "_slots" };
    let locals_param = if state.used_locals { "locals" } else { "_locals" };
    let mut_kw = if state.wrote_target { "mut " } else { "" };
    let init = string_init_expr(static_literal_bytes(&layout.nodes, false));
    let mut lines = Vec::with_capacity(state.lines.len() + 9);
    lines.push(format!("pub fn render_layout_{ident}("));
    lines.push(format!("    {body_param}: &str,"));
    lines.push(format!("    {slots_param}: &std::collections::BTreeMap<&str, String>,"));
    lines.push(format!("    {locals_param}: &std::collections::BTreeMap<&str, String>,"));
    lines.push(") -> String {".to_string());
    lines.push(format!("    let {mut_kw}out = {init};"));
    if state.used_locale {
        lines.push("    let __locale = locals.get(\"__locale\").and_then(|s| Locale::from_str_opt(s)).unwrap_or(Locale::DEFAULT);".to_string());
    }
    lines.extend(state.lines);
    lines.push("    out".to_string());
    lines.push("}".to_string());
    lines.join("\n")
}

fn emit_named_layout_dispatcher(ir: &HtmlIr) -> String {
    let mut seen = BTreeSet::new();
    let mut arms = Vec::new();
    for layout in &ir.layouts {
        let ident = sanitize_ident(&layout.name);
        let mut pats = Vec::new();
        if seen.insert(layout.name.clone()) { pats.push(format!("{:?}", layout.name)); }
        let alt = match layout.name.strip_prefix("layouts/") {
            Some(stripped) => stripped.to_string(),
            None => format!("layouts/{}", layout.name),
        };
        if seen.insert(alt.clone()) { pats.push(format!("{alt:?}")); }
        if !pats.is_empty() {
            arms.push(format!("        {} => Some(render_layout_{ident}(body, slots, locals)),", pats.join(" | ")));
        }
    }
    let mut lines = Vec::with_capacity(arms.len() + 8);
    lines.push("fn render_named_layout(".to_string());
    lines.push("    name: &str,".to_string());
    lines.push("    body: &str,".to_string());
    lines.push("    slots: &std::collections::BTreeMap<&str, String>,".to_string());
    lines.push("    locals: &std::collections::BTreeMap<&str, String>,".to_string());
    lines.push(") -> Option<String> {".to_string());
    lines.push("    match name {".to_string());
    lines.extend(arms);
    lines.push("        _ => None,".to_string());
    lines.push("    }".to_string());
    lines.push("}".to_string());
    lines.join("\n")
}

fn emit_partial_map_fn(ir: &HtmlIr, partial: &PartialSpec) -> String {
    let ident = sanitize_ident(&partial.name);
    if partial.nodes.is_empty() {
        return format!("pub fn render_partial_map_{ident}(_locals: &std::collections::BTreeMap<&str, String>) -> String {{\n    String::new()\n}}");
    }
    if let [TemplateNode::Literal(lit)] = partial.nodes.as_slice() {
        return format!("pub fn render_partial_map_{ident}(_locals: &std::collections::BTreeMap<&str, String>) -> String {{\n    String::from({lit:?})\n}}");
    }
    let mut state = MapEmitState::default();
    emit_map_nodes(ir, &partial.nodes, EmitMode::Partial, ("partial", &partial.name), "out", &[], 4, &mut state);
    let locals_param = if state.used_locals { "locals" } else { "_locals" };
    let mut_kw = if state.wrote_target { "mut " } else { "" };
    let init = string_init_expr(static_literal_bytes(&partial.nodes, false));
    let mut lines = Vec::with_capacity(state.lines.len() + 6);
    lines.push(format!("pub fn render_partial_map_{ident}({locals_param}: &std::collections::BTreeMap<&str, String>) -> String {{"));
    lines.push(format!("    let {mut_kw}out = {init};"));
    if state.used_locale {
        lines.push("    let __locale = locals.get(\"__locale\").and_then(|s| Locale::from_str_opt(s)).unwrap_or(Locale::DEFAULT);".to_string());
    }
    lines.extend(state.lines);
    lines.push("    out".to_string());
    lines.push("}".to_string());
    lines.join("\n")
}

fn emit_view_map_fn(ir: &HtmlIr, view: &ViewSpec) -> String {
    let ident = sanitize_ident(&view.name);
    let has_layouts = !ir.layouts.is_empty();
    let mut state = MapEmitState::default();
    emit_map_nodes(ir, &view.nodes, EmitMode::View { collect_slots: has_layouts }, ("view", &view.name), "body", &[], 4, &mut state);
    let layout_param = if has_layouts { "layout_override" } else { "_layout_override" };
    let locals_param = if has_layouts || state.used_locals { "locals" } else { "_locals" };
    let body_mut = if state.wrote_target { "mut " } else { "" };
    let init = string_init_expr(static_literal_bytes(&view.nodes, true));
    let mut lines = Vec::with_capacity(state.lines.len() + 14);
    lines.push(format!("pub fn render_view_{ident}("));
    lines.push(format!("    {layout_param}: Option<&str>,"));
    lines.push(format!("    {locals_param}: &std::collections::BTreeMap<&str, String>,"));
    lines.push(") -> String {".to_string());
    lines.push(format!("    let {body_mut}body = {init};"));
    if has_layouts {
        let slots_mut = if state.wrote_slots { "mut " } else { "" };
        lines.push(format!("    let {slots_mut}slots: std::collections::BTreeMap<&str, String> = std::collections::BTreeMap::new();"));
    }
    if state.used_locale {
        lines.push("    let __locale = locals.get(\"__locale\").and_then(|s| Locale::from_str_opt(s)).unwrap_or(Locale::DEFAULT);".to_string());
    }
    lines.extend(state.lines);
    if has_layouts {
        let default_expr = match ir.resolved_layout_name(view) {
            Some(lname) => format!("Some({lname:?})"),
            None => "None".to_string(),
        };
        lines.push(format!("    let effective_layout: Option<&str> = layout_override.or({default_expr});"));
        lines.push("    if let Some(lname) = effective_layout {".to_string());
        lines.push("        if let Some(rendered) = render_named_layout(lname, &body, &slots, locals) {".to_string());
        lines.push("            return rendered;".to_string());
        lines.push("        }".to_string());
        lines.push("    }".to_string());
    }
    lines.push("    body".to_string());
    lines.push("}".to_string());
    lines.join("\n")
}

fn emit_view_dispatcher(ir: &HtmlIr) -> String {
    if ir.views.is_empty() {
        return "pub fn render_view(\n    _name: &str,\n    _layout_override: Option<&str>,\n    _locals: &std::collections::BTreeMap<&str, String>,\n) -> Option<String> {\n    None\n}".to_string();
    }
    let mut lines = Vec::with_capacity(ir.views.len() + 8);
    lines.push("pub fn render_view(\n    name: &str,\n    layout_override: Option<&str>,\n    locals: &std::collections::BTreeMap<&str, String>,\n) -> Option<String> {\n    match name {".to_string());
    for view in &ir.views {
        let ident = sanitize_ident(&view.name);
        lines.push(format!("        {:?} => Some(render_view_{ident}(layout_override, locals)),", view.name));
    }
    lines.push("        _ => None,\n    }\n}".to_string());
    lines.join("\n")
}

/// Emits the top-level `render_partial` dispatcher function for all declared partials.
pub fn emit_partial_dispatcher(ir: &HtmlIr) -> String {
    if ir.partials.is_empty() {
        return "pub fn render_partial(\n    _name: &str,\n    _locals: &std::collections::BTreeMap<&str, String>,\n) -> Option<String> {\n    None\n}".to_string();
    }
    let mut lines = Vec::with_capacity(ir.partials.len() + 7);
    lines.push("pub fn render_partial(\n    name: &str,\n    locals: &std::collections::BTreeMap<&str, String>,\n) -> Option<String> {\n    match name {".to_string());
    for partial in &ir.partials {
        let ident = sanitize_ident(&partial.name);
        lines.push(format!("        {:?} => Some(render_partial_map_{ident}(locals)),", partial.name));
    }
    lines.push("        _ => None,\n    }\n}".to_string());
    lines.join("\n")
}

/// Emits map-backed layout, partial, view, and dispatcher functions appended to `src/views.rs`.
pub fn emit_map_views(ir: &HtmlIr) -> String {
    let mut out = String::new();
    for layout in &ir.layouts { out.push_str(&emit_layout_fn(ir, layout)); out.push_str("\n\n"); }
    if !ir.layouts.is_empty() { out.push_str(&emit_named_layout_dispatcher(ir)); out.push_str("\n\n"); }
    for partial in &ir.partials { out.push_str(&emit_partial_map_fn(ir, partial)); out.push_str("\n\n"); }
    out.push_str(&emit_partial_dispatcher(ir));
    out.push_str("\n\n");
    for view in &ir.views { out.push_str(&emit_view_map_fn(ir, view)); out.push_str("\n\n"); }
    out.push_str(&emit_view_dispatcher(ir));
    out.push('\n');
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::emit::emit_views_rs;
    use crate::ir::HtmlOptions;
    use r2r_core::types::{ScalarType, Type};

    #[test]
    fn partial_dispatcher_emits_and_compiles_with_and_without_partials() {
        let mut ir = HtmlIr {
            name: "site".into(), version: "0.1.0".into(), source: "site.rbst".into(),
            options: HtmlOptions::default(), layouts: vec![], partials: vec![], views: vec![],
            tagged_enums: vec![], newtypes: vec![], resource_budget: None, locales: Default::default(),
        };
        let empty_rs = emit_views_rs(&ir);
        assert!(empty_rs.contains("pub fn render_partial("));
        ir.partials.push(PartialSpec {
            name: "messages/card".into(),
            locals: vec![crate::ir::LocalSpec { name: "body".into(), ty: Type::Scalar(ScalarType::String), explicit_type: true, line: 1 }],
            template: "<p>{{ body }}</p>".into(),
            nodes: vec![TemplateNode::Literal("<p>".into()), TemplateNode::EscapedVar { name: "body".into(), line: 1 }, TemplateNode::Literal("</p>".into())],
            line: 1,
        });
        let full_rs = emit_views_rs(&ir);
        assert!(full_rs.contains("\"messages/card\" => Some(render_partial_map_messages_card(locals)),"));
        let harness = format!(
            "{full_rs}\nmod empty_mod {{ {empty_rs} }}\nfn main() {{ let mut m = std::collections::BTreeMap::new(); m.insert(\"body\", \"hi & <bye>\".into()); assert_eq!(render_partial(\"messages/card\", &m).as_deref(), Some(\"<p>hi &amp; &lt;bye&gt;</p>\")); assert_eq!(render_partial(\"x\", &m), None); assert_eq!(empty_mod::render_partial(\"messages/card\", &m), None); }}\n"
        );
        let tmp = std::env::temp_dir().join(format!("r2r_html_partial_test_{}", std::process::id()));
        let (src, bin) = (tmp.with_extension("rs"), tmp.with_extension("bin"));
        std::fs::write(&src, harness).unwrap();
        assert!(std::process::Command::new("rustc").args(["--edition", "2021", "-D", "warnings", "-o"]).arg(&bin).arg(&src).status().unwrap().success());
        assert!(std::process::Command::new(&bin).status().unwrap().success());
        let _ = std::fs::remove_file(&src);
        let _ = std::fs::remove_file(&bin);
    }
}
