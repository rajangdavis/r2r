use crate::ir::{sanitize_ident, HtmlIr, LayoutSpec, PartialSpec, TemplateNode, ViewSpec};
use crate::template::{collect_referenced_vars, is_literal_arg, unquote_literal};
use std::collections::BTreeSet;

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
    used_body: bool,
    used_slots: bool,
    wrote_slots: bool,
}

fn local_str_expr(name: &str, bound: &BTreeSet<String>, state: &mut MapEmitState) -> String {
    if bound.contains(name) {
        name.to_string()
    } else {
        state.used_locals = true;
        format!("locals.get({name:?}).map(String::as_str).unwrap_or(\"\")")
    }
}

fn emit_map_nodes(
    ir: &HtmlIr,
    nodes: &[TemplateNode],
    mode: EmitMode,
    target: &str,
    bound: &BTreeSet<String>,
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
            TemplateNode::EscapedVar { name, .. } => {
                let expr = local_str_expr(name, bound, state);
                state.wrote_target = true;
                state.lines.push(format!("{pad}{target}.push_str(&escape_html({expr}));"));
            }
            TemplateNode::RawVar { name, .. } => {
                let expr = local_str_expr(name, bound, state);
                state.wrote_target = true;
                state.lines.push(format!("{pad}{target}.push_str({expr});"));
            }
            TemplateNode::SanitizedVar { name, .. } => {
                let expr = local_str_expr(name, bound, state);
                state.wrote_target = true;
                state.lines.push(format!("{pad}{target}.push_str(&sanitize_html({expr}));"));
            }
            TemplateNode::AssetPath { logical, .. } => {
                state.wrote_target = true;
                state.lines.push(format!("{pad}{target}.push_str(&asset_path({logical:?}));"));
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
                    state.lines.push(format!(
                        "{pad}if let Some(_s) = slots.get({slot:?}) {{ {target}.push_str(_s); }}"
                    ));
                }
            }
            TemplateNode::ContentFor { slot, body, .. } => {
                if matches!(mode, EmitMode::View { collect_slots: true }) {
                    let mut slot_state = MapEmitState::default();
                    emit_map_nodes(
                        ir,
                        body,
                        EmitMode::View { collect_slots: false },
                        "_slot_buf",
                        bound,
                        indent + 4,
                        &mut slot_state,
                    );
                    state.used_locals |= slot_state.used_locals;
                    state.wrote_slots = true;
                    let mut_kw = if slot_state.wrote_target { "mut " } else { "" };
                    state.lines.push(format!("{pad}{{"));
                    state.lines.push(format!("{pad}    let {mut_kw}_slot_buf = String::new();"));
                    state.lines.extend(slot_state.lines);
                    state.lines.push(format!("{pad}    slots.insert({slot:?}, _slot_buf);"));
                    state.lines.push(format!("{pad}}}"));
                }
            }
            TemplateNode::If { cond, then_branch, else_branch, .. } => {
                let expr = local_str_expr(cond, bound, state);
                state.lines.push(format!("{pad}if !{expr}.is_empty() {{"));
                emit_map_nodes(ir, then_branch, mode, target, bound, indent + 4, state);
                if else_branch.is_empty() {
                    state.lines.push(format!("{pad}}}"));
                } else {
                    state.lines.push(format!("{pad}}} else {{"));
                    emit_map_nodes(ir, else_branch, mode, target, bound, indent + 4, state);
                    state.lines.push(format!("{pad}}}"));
                }
            }
            TemplateNode::IfEq { var, literal, negated, then_branch, else_branch, .. } => {
                let expr = local_str_expr(var, bound, state);
                let op = if *negated { "!=" } else { "==" };
                state.lines.push(format!("{pad}if {expr} {op} {literal:?} {{"));
                emit_map_nodes(ir, then_branch, mode, target, bound, indent + 4, state);
                if else_branch.is_empty() {
                    state.lines.push(format!("{pad}}}"));
                } else {
                    state.lines.push(format!("{pad}}} else {{"));
                    emit_map_nodes(ir, else_branch, mode, target, bound, indent + 4, state);
                    state.lines.push(format!("{pad}}}"));
                }
            }
            TemplateNode::For { item, list, body, .. } => {
                let used = collect_referenced_vars(body).contains(item);
                let loop_var = if used { item.as_str() } else { "_" };
                let list_expr = local_str_expr(list, bound, state);
                state.lines.push(format!("{pad}for {loop_var} in {list_expr}.lines() {{"));
                let mut inner = bound.clone();
                inner.insert(item.clone());
                emit_map_nodes(ir, body, mode, target, &inner, indent + 4, state);
                state.lines.push(format!("{pad}}}"));
            }
            TemplateNode::PartialCall { name, args, .. } => {
                if ir.find_partial(name).is_some() {
                    let pident = sanitize_ident(name);
                    state.used_locals = true;
                    state.wrote_target = true;
                    if args.is_empty() {
                        state.lines.push(format!(
                            "{pad}{target}.push_str(&render_partial_map_{pident}(locals));"
                        ));
                    } else {
                        state.lines.push(format!("{pad}{{"));
                        state.lines.push(format!("{pad}    let mut _p_locals = locals.clone();"));
                        for (k, raw_v) in args {
                            let val_expr = if is_literal_arg(raw_v) {
                                if let Some(u) = unquote_literal(raw_v) {
                                    format!("{u:?}.to_string()")
                                } else {
                                    format!("{:?}.to_string()", raw_v.trim())
                                }
                            } else if bound.contains(raw_v) {
                                format!("{raw_v}.to_string()")
                            } else {
                                format!("locals.get({raw_v:?}).cloned().unwrap_or_default()")
                            };
                            state.lines.push(format!(
                                "{pad}    _p_locals.insert({k:?}, {val_expr});"
                            ));
                        }
                        state.lines.push(format!(
                            "{pad}    {target}.push_str(&render_partial_map_{pident}(&_p_locals));"
                        ));
                        state.lines.push(format!("{pad}}}"));
                    }
                }
            }
        }
    }
}

fn emit_layout_fn(ir: &HtmlIr, layout: &LayoutSpec) -> String {
    let ident = sanitize_ident(&layout.name);
    let mut state = MapEmitState::default();
    emit_map_nodes(ir, &layout.nodes, EmitMode::Layout, "out", &BTreeSet::new(), 4, &mut state);
    let body_param = if state.used_body { "body" } else { "_body" };
    let slots_param = if state.used_slots { "slots" } else { "_slots" };
    let locals_param = if state.used_locals { "locals" } else { "_locals" };
    let mut_kw = if state.wrote_target { "mut " } else { "" };

    let mut lines = Vec::with_capacity(state.lines.len() + 8);
    lines.push(format!("pub fn render_layout_{ident}("));
    lines.push(format!("    {body_param}: &str,"));
    lines.push(format!("    {slots_param}: &std::collections::BTreeMap<&str, String>,"));
    lines.push(format!("    {locals_param}: &std::collections::BTreeMap<&str, String>,"));
    lines.push(") -> String {".to_string());
    lines.push(format!("    let {mut_kw}out = String::new();"));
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
        if seen.insert(layout.name.clone()) {
            pats.push(format!("{:?}", layout.name));
        }
        let alt = if let Some(stripped) = layout.name.strip_prefix("layouts/") {
            stripped.to_string()
        } else {
            format!("layouts/{}", layout.name)
        };
        if seen.insert(alt.clone()) {
            pats.push(format!("{alt:?}"));
        }
        if !pats.is_empty() {
            arms.push(format!(
                "        {} => Some(render_layout_{ident}(body, slots, locals)),",
                pats.join(" | ")
            ));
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
        return format!(
            "pub fn render_partial_map_{ident}(_locals: &std::collections::BTreeMap<&str, String>) -> String {{\n    String::new()\n}}"
        );
    }
    if let [TemplateNode::Literal(lit)] = partial.nodes.as_slice() {
        return format!(
            "pub fn render_partial_map_{ident}(_locals: &std::collections::BTreeMap<&str, String>) -> String {{\n    String::from({lit:?})\n}}"
        );
    }
    let mut state = MapEmitState::default();
    emit_map_nodes(ir, &partial.nodes, EmitMode::Partial, "out", &BTreeSet::new(), 4, &mut state);
    let locals_param = if state.used_locals { "locals" } else { "_locals" };
    let mut_kw = if state.wrote_target { "mut " } else { "" };

    let mut lines = Vec::with_capacity(state.lines.len() + 5);
    lines.push(format!(
        "pub fn render_partial_map_{ident}({locals_param}: &std::collections::BTreeMap<&str, String>) -> String {{"
    ));
    lines.push(format!("    let {mut_kw}out = String::new();"));
    lines.extend(state.lines);
    lines.push("    out".to_string());
    lines.push("}".to_string());
    lines.join("\n")
}

fn emit_view_map_fn(ir: &HtmlIr, view: &ViewSpec) -> String {
    let ident = sanitize_ident(&view.name);
    let has_layouts = !ir.layouts.is_empty();
    let mut state = MapEmitState::default();
    emit_map_nodes(
        ir,
        &view.nodes,
        EmitMode::View { collect_slots: has_layouts },
        "body",
        &BTreeSet::new(),
        4,
        &mut state,
    );

    let layout_param = if has_layouts { "layout_override" } else { "_layout_override" };
    let locals_param = if has_layouts || state.used_locals { "locals" } else { "_locals" };
    let body_mut = if state.wrote_target { "mut " } else { "" };

    let mut lines = Vec::with_capacity(state.lines.len() + 14);
    lines.push(format!("pub fn render_view_{ident}("));
    lines.push(format!("    {layout_param}: Option<&str>,"));
    lines.push(format!("    {locals_param}: &std::collections::BTreeMap<&str, String>,"));
    lines.push(") -> String {".to_string());
    lines.push(format!("    let {body_mut}body = String::new();"));
    if has_layouts {
        let slots_mut = if state.wrote_slots { "mut " } else { "" };
        lines.push(format!(
            "    let {slots_mut}slots: std::collections::BTreeMap<&str, String> = std::collections::BTreeMap::new();"
        ));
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
        return concat!(
            "pub fn render_view(\n",
            "    _name: &str,\n",
            "    _layout_override: Option<&str>,\n",
            "    _locals: &std::collections::BTreeMap<&str, String>,\n",
            ") -> Option<String> {\n",
            "    None\n",
            "}"
        )
        .to_string();
    }
    let mut lines = Vec::with_capacity(ir.views.len() + 8);
    lines.push("pub fn render_view(".to_string());
    lines.push("    name: &str,".to_string());
    lines.push("    layout_override: Option<&str>,".to_string());
    lines.push("    locals: &std::collections::BTreeMap<&str, String>,".to_string());
    lines.push(") -> Option<String> {".to_string());
    lines.push("    match name {".to_string());
    for view in &ir.views {
        let ident = sanitize_ident(&view.name);
        lines.push(format!(
            "        {:?} => Some(render_view_{ident}(layout_override, locals)),",
            view.name
        ));
    }
    lines.push("        _ => None,".to_string());
    lines.push("    }".to_string());
    lines.push("}".to_string());
    lines.join("\n")
}

/// Emits map-backed layout, partial, view, and dispatcher functions appended to `src/views.rs`.
pub fn emit_map_views(ir: &HtmlIr) -> String {
    let mut out = String::new();
    for layout in &ir.layouts {
        out.push_str(&emit_layout_fn(ir, layout));
        out.push_str("\n\n");
    }
    if !ir.layouts.is_empty() {
        out.push_str(&emit_named_layout_dispatcher(ir));
        out.push_str("\n\n");
    }
    for partial in &ir.partials {
        out.push_str(&emit_partial_map_fn(ir, partial));
        out.push_str("\n\n");
    }
    for view in &ir.views {
        out.push_str(&emit_view_map_fn(ir, view));
        out.push_str("\n\n");
    }
    out.push_str(&emit_view_dispatcher(ir));
    out.push('\n');
    out
}
