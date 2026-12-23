use crate::emit_helpers::{
    as_str_ref, as_str_slice, build_importmap_html, emit_image_tag,
    emit_sanitized_string, loop_meta_bool_expr, loop_meta_str_expr,
};
use crate::emit_tags::{
    emit_block_tag_close, emit_block_tag_open, emit_signed_helper, estimate_block_tag_bytes,
    scan_loop_meta_usage_full,
};
use crate::emit_actionview::{build_cache_key_expr, emit_cache_wrapper, emit_turbo_frame_close, emit_turbo_frame_open, emit_turbo_stream_from, emit_view_helper};
use crate::emit_form::emit_form_field;
use crate::emit_locales::{emit_localize_call_string, emit_translate_call_string};
use crate::emit_slots::{count_content_for_slots, emit_slot_insert_lines, nodes_have_content_for, partial_has_content_for};
use crate::ir::{sanitize_ident, HtmlIr, LayoutSpec, PartialSpec, TemplateNode, ViewSpec};
use crate::locales::resolve_translation_key;
use crate::template::{is_literal_arg, split_parent_prefix, unquote_literal};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Copy, PartialEq, Eq)]
enum SlotTarget { None, Map, OptMap }

#[derive(Clone, Copy, PartialEq, Eq)]
enum EmitMode { Layout, Body { target_is_ref: bool, slots: SlotTarget } }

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
    used_fields: BTreeSet<String>,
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
            TemplateNode::BlockTag { kind, path, attrs, body, .. } => total += estimate_block_tag_bytes(*kind, path, attrs) + static_literal_bytes(body, skip_content_for),
            TemplateNode::TurboFrameTag { body, .. } | TemplateNode::CacheBlock { body, .. } => total += 32 + static_literal_bytes(body, skip_content_for),
            _ => {}
        }
    }
    total
}

fn map_dom_id_expr(rec: &str, loops: &[(String, String)], state: &mut MapEmitState) -> String {
    let (climb, rest) = split_parent_prefix(rec);
    let visible = loops.len().saturating_sub(climb);
    for (item, rid) in loops[..visible].iter().rev() {
        if item == rest { state.used_bound.insert(rid.clone()); state.used_fields.insert(rid.clone()); return format!("_f_{rid}.get(\"id\").map(String::as_str).unwrap_or({rid}.as_str())"); }
    }
    state.used_locals = true;
    let id_key = format!("{rest}.id");
    format!("locals.get_local({id_key:?}).or_else(|| locals.get_local({rest:?})).unwrap_or(\"\")")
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
            return (format!("{rust_ident}.as_str()"), false);
        }
        if let Some((root, field)) = rest.split_once('.') {
            if item == root {
                state.used_bound.insert(rust_ident.clone());
                state.used_fields.insert(rust_ident.clone());
                return (format!("_f_{rust_ident}.get({field:?}).map(String::as_str).unwrap_or(\"\")"), false);
            }
        }
    }
    state.used_locals = true;
    (format!("locals.get_local({rest:?}).unwrap_or(\"\")"), false)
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
                state.lines.push(format!("{pad}{target}.push_str(&*asset_path_cow({logical:?}));"));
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
                    state.lines.push(format!("{pad}if let Some((_, _s)) = slots.iter().rev().find(|(k, _)| *k == {slot:?}) {{ {target}.push_str(_s); }}"));
                }
            }
            TemplateNode::ContentFor { slot, body, .. } => {
                if let EmitMode::Body { slots: st @ (SlotTarget::Map | SlotTarget::OptMap), .. } = mode {
                    let mut slot_state = MapEmitState::default();
                    emit_map_nodes(ir, body, EmitMode::Body { target_is_ref: false, slots: st }, scope, "_slot_buf", loops, indent + 4, &mut slot_state);
                    state.used_locals |= slot_state.used_locals;
                    state.used_locale |= slot_state.used_locale;
                    state.used_bound.extend(slot_state.used_bound);
                    state.used_fields.extend(slot_state.used_fields);
                    state.wrote_slots = true;
                    let mut_kw = if slot_state.wrote_target { "mut " } else { "" };
                    let init = string_init_expr(static_literal_bytes(body, false));
                    state.lines.push(if st == SlotTarget::OptMap { format!("{pad}if slots.is_some() {{") } else { format!("{pad}{{") });
                    state.lines.push(format!("{pad}    let {mut_kw}_slot_buf = {init};"));
                    state.lines.extend(slot_state.lines);
                    if st == SlotTarget::OptMap {
                        state.lines.push(format!("{pad}    if let Some(_slots_map) = slots.as_deref_mut() {{"));
                        emit_slot_insert_lines("_slots_map", slot, "_slot_buf", &format!("{pad}        "), &mut state.lines);
                        state.lines.push(format!("{pad}    }}"));
                    } else {
                        emit_slot_insert_lines("slots", slot, "_slot_buf", &format!("{pad}    "), &mut state.lines);
                    }
                    state.lines.push(format!("{pad}}}"));
                }
            }
            TemplateNode::If { cond, empty_check, then_branch, else_branch, .. } => {
                let ce = if cond.starts_with("loop.") {
                    loop_meta_bool_expr(cond, loops.len().saturating_sub(1)).unwrap_or_else(|| "false".into())
                } else {
                    let (expr, _owned) = local_str_expr(cond, loops, state);
                    if *empty_check { format!("{expr}.is_empty()") } else { format!("!({expr}.is_empty() || {expr} == \"false\")") }
                };
                state.lines.push(format!("{pad}if {ce} {{"));
                emit_map_nodes(ir, then_branch, mode, scope, target, loops, indent + 4, state);
                if !else_branch.is_empty() {
                    state.lines.push(format!("{pad}}} else {{"));
                    emit_map_nodes(ir, else_branch, mode, scope, target, loops, indent + 4, state);
                }
                state.lines.push(format!("{pad}}}"));
            }
            TemplateNode::IfEq { var, literal, negated, rhs_is_var, then_branch, else_branch, .. } => {
                let (expr, owned) = local_str_expr(var, loops, state);
                let lhs_s = as_str_slice(expr, owned);
                let rhs_s = if *rhs_is_var { let (re, ro) = local_str_expr(literal, loops, state); as_str_slice(re, ro) } else { format!("{literal:?}") };
                let op = if *negated { "!=" } else { "==" };
                state.lines.push(format!("{pad}if {lhs_s} {op} {rhs_s} {{"));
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
                let need_fields = body_state.used_fields.remove(&rust_ident);
                let loop_var = if body_state.used_bound.remove(&rust_ident) || need_fields { rust_ident.as_str() } else { "_" };
                state.wrote_target |= body_state.wrote_target;
                state.used_locals |= body_state.used_locals;
                state.used_locale |= body_state.used_locale;
                state.used_body |= body_state.used_body;
                state.used_slots |= body_state.used_slots;
                state.wrote_slots |= body_state.wrote_slots;
                state.used_bound.extend(body_state.used_bound);
                state.used_fields.extend(body_state.used_fields);
                let list_ref = if _owned { format!("&{list_expr}") } else { list_expr.clone() };
                state.lines.push(format!("{pad}let _loop_items_{depth}: Vec<String> = r2r_for_items({list_ref});"));
                if usage.uses_len { state.lines.push(format!("{pad}let _loop_len_{depth} = _loop_items_{depth}.len();")); }
                if usage.uses_idx {
                    state.lines.push(format!("{pad}for (_loop_idx_{depth}, {loop_var}) in _loop_items_{depth}.into_iter().enumerate() {{"));
                } else {
                    state.lines.push(format!("{pad}for {loop_var} in _loop_items_{depth} {{"));
                }
                if need_fields {
                    state.lines.push(format!("{pad}    let _f_{rust_ident} = r2r_item_fields({rust_ident}.as_str());"));
                }
                state.lines.extend(body_state.lines);
                state.lines.push(format!("{pad}}}"));
            }
            TemplateNode::PartialCall { name, args, .. } => {
                if ir.find_partial(name).is_some() {
                    let pident = sanitize_ident(name);
                    state.used_locals = true;
                    state.wrote_target = true;
                    let out_arg = if matches!(mode, EmitMode::Body { target_is_ref: true, .. }) { target.to_string() } else { format!("&mut {target}") };
                    let (fn_suf, tail) = match mode {
                        EmitMode::Body { slots: SlotTarget::Map, .. } if partial_has_content_for(ir, name) => { state.wrote_slots = true; ("_into_slots", format!("{out_arg}, Some(&mut slots)")) }
                        EmitMode::Body { slots: SlotTarget::OptMap, .. } if partial_has_content_for(ir, name) => { state.wrote_slots = true; ("_into_slots", format!("{out_arg}, slots.as_deref_mut()")) }
                        _ => ("_into", out_arg),
                    };
                    if args.is_empty() {
                        state.lines.push(format!("{pad}render_partial_map_{pident}{fn_suf}(locals, {tail});"));
                    } else {
                        let mut owned_binds = Vec::new();
                        let mut entries = Vec::with_capacity(args.len());
                        for (idx, (k, raw_v)) in args.iter().enumerate() {
                            if is_literal_arg(raw_v) {
                                let lit = match unquote_literal(raw_v) {
                                    Some(u) => u,
                                    None => { let t = raw_v.trim(); if t == "false" { String::new() } else { t.to_string() } }
                                };
                                entries.push(format!("({k:?}, {lit:?})"));
                            } else {
                                let (e, owned) = local_str_expr(raw_v, loops, state);
                                if owned {
                                    owned_binds.push(format!("{pad}    let _p_arg_{idx} = {e};"));
                                    entries.push(format!("({k:?}, _p_arg_{idx}.as_str())"));
                                } else {
                                    entries.push(format!("({k:?}, {e})"));
                                }
                            }
                        }
                        state.lines.push(format!("{pad}{{"));
                        state.lines.extend(owned_binds);
                        state.lines.push(format!("{pad}    let _p_locals = OverlayLocals {{ parent: locals, overrides: &[{}] }};", entries.join(", ")));
                        state.lines.push(format!("{pad}    render_partial_map_{pident}{fn_suf}(&_p_locals, {tail});"));
                        state.lines.push(format!("{pad}}}"));
                    }
                }
            }
            TemplateNode::Translate { key, args, .. } => {
                let resolved = resolve_translation_key(scope.0, scope.1, key);
                let (mut arg_exprs, mut count_i64) = (BTreeMap::new(), None);
                for (k, raw_v) in args {
                    let expr = if is_literal_arg(raw_v) { unquote_literal(raw_v).map_or_else(|| format!("{:?}", raw_v.trim()), |u| format!("{u:?}")) } else { let (e, o) = local_str_expr(raw_v, loops, state); as_str_ref(e, o) };
                    if k == "count" { count_i64 = Some(if let Ok(n) = raw_v.trim().parse::<i64>() { format!("{n}i64") } else { format!("({expr}).trim().parse::<i64>().unwrap_or(0)") }); }
                    arg_exprs.insert(k.clone(), expr);
                }
                state.used_locale = true; state.used_locals = true; state.wrote_target = true;
                state.lines.push(format!("{pad}{}", emit_translate_call_string(ir, &resolved, target, "__locale", &arg_exprs, count_i64.as_deref())));
            }
            TemplateNode::Localize { expr, format, .. } => {
                let val = if is_literal_arg(expr) { unquote_literal(expr).map_or_else(|| format!("{:?}", expr.trim()), |u| format!("{u:?}")) } else { let (e, o) = local_str_expr(expr, loops, state); as_str_ref(e, o) };
                state.used_locale = true; state.used_locals = true; state.wrote_target = true;
                state.lines.push(format!("{pad}{}", emit_localize_call_string(target, "__locale", &val, format)));
            }
            TemplateNode::CsrfToken { .. } => { state.used_locals = true; state.wrote_target = true; state.lines.push(format!("{pad}if let Some(__csrf) = locals.get_local(\"__csrf_token\") {{ write_escaped_html(&mut {target}, __csrf); }}")); }
            TemplateNode::SignedHelper { kind, .. } => { state.wrote_target = true; let mut tmp = Vec::new(); emit_signed_helper(ir, kind, target, &pad, false, &mut tmp, |v, i| { let (e, o) = local_str_expr(v, loops, state); if i { (format!("({e}).parse::<i64>().unwrap_or(0)"), false) } else { (e, o) } }); state.lines.extend(tmp); }
            TemplateNode::BlockTag { kind, path, attrs, method, multipart, accept_charset, form_ctx, body, .. } => {
                state.wrote_target = true; let mut tmp = Vec::new();
                let csrf = form_ctx.as_ref().map(|_| { state.used_locals = true; "locals.get_local(\"__csrf_token\").or_else(|| locals.get_local(\"csrf_token\")).unwrap_or(\"\")" });
                emit_block_tag_open(ir, *kind, path, attrs, method.as_deref(), *multipart, accept_charset.as_deref(), form_ctx.as_ref(), csrf, target, &pad, false, &mut tmp, |v, i| { let (e, o) = local_str_expr(v, loops, state); if i { (format!("({e}).parse::<i64>().unwrap_or(0)"), false) } else { (e, o) } });
                state.lines.extend(tmp); emit_map_nodes(ir, body, mode, scope, target, loops, indent, state); emit_block_tag_close(*kind, target, &pad, false, &mut state.lines);
            }
            TemplateNode::FormField { kind, field, scope: fscope, model, errors_var, arg, options, attrs, .. } => {
                state.wrote_target = true; state.used_locals = true; let mut tmp = Vec::new();
                let ej = match errors_var.as_deref() { Some(e) => format!("r2r_locals_errors_json(locals, Some({e:?}))"), None => "r2r_locals_errors_json(locals, None)".into() };
                emit_form_field(ir, *kind, field, fscope.as_deref(), model.as_deref(), &ej, arg.as_deref(), options, attrs, target, &pad, false, &mut tmp, |v, _| local_str_expr(v, loops, state));
                state.lines.extend(tmp);
            }
            TemplateNode::ViewHelper { kind, args, kwargs, .. } => {
                state.wrote_target = true; let mut tmp = Vec::new();
                let dv = (*kind == crate::ir::ViewHelperKind::DomId && !is_literal_arg(&args[0])).then(|| map_dom_id_expr(&args[0], loops, state));
                emit_view_helper(*kind, args, kwargs, dv.as_deref(), target, &pad, false, &mut tmp, |v, _| local_str_expr(v, loops, state));
                state.lines.extend(tmp);
            }
            TemplateNode::TurboFrameTag { id_expr, id_is_dom_id, dom_id_prefix, attrs, body, .. } => {
                state.wrote_target = true; let mut tmp = Vec::new();
                let dv = (*id_is_dom_id && !is_literal_arg(id_expr)).then(|| map_dom_id_expr(id_expr, loops, state));
                emit_turbo_frame_open(ir, id_expr, *id_is_dom_id, dom_id_prefix.as_deref(), dv.as_deref(), attrs, target, &pad, false, &mut tmp, |v, _| local_str_expr(v, loops, state));
                state.lines.extend(tmp); emit_map_nodes(ir, body, mode, scope, target, loops, indent, state); emit_turbo_frame_close(target, &pad, false, &mut state.lines);
            }
            TemplateNode::TurboStreamFrom { channel, .. } => { state.wrote_target = true; let mut tmp = Vec::new(); emit_turbo_stream_from(channel, target, &pad, false, &mut tmp, |v, _| local_str_expr(v, loops, state)); state.lines.extend(tmp); }
            TemplateNode::CacheBlock { key, expires_in, skip_digest, body, .. } => {
                state.wrote_target = true; let kexpr = build_cache_key_expr(scope.1, key, *skip_digest, body, |v, _| local_str_expr(v, loops, state));
                let mut cs = MapEmitState::default();
                let bm = match mode { EmitMode::Body { slots, .. } => EmitMode::Body { target_is_ref: false, slots }, EmitMode::Layout => EmitMode::Layout };
                emit_map_nodes(ir, body, bm, scope, "__cache_buf", loops, indent + 8, &mut cs);
                state.used_locals |= cs.used_locals; state.used_locale |= cs.used_locale; state.used_body |= cs.used_body; state.used_slots |= cs.used_slots; state.wrote_slots |= cs.wrote_slots; state.used_bound.extend(cs.used_bound); state.used_fields.extend(cs.used_fields);
                emit_cache_wrapper(&kexpr, *expires_in, target, &pad, false, cs.wrote_target, cs.lines, &mut state.lines);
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
    lines.push(format!("pub fn render_layout_{ident}({body_param}: &str, {slots_param}: &[(&'static str, String)], {locals_param}: &dyn HtmlLocals) -> String {{\n    let {mut_kw}out = {init};"));
    if state.used_locale {
        lines.push("    let __locale = locals.get_local(\"__locale\").and_then(|s| Locale::from_str_opt(s)).unwrap_or(Locale::DEFAULT);".to_string());
    }
    lines.extend(state.lines);
    lines.push("    out\n}".to_string());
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
    lines.push("fn render_named_layout(name: &str, body: &str, slots: &[(&'static str, String)], locals: &dyn HtmlLocals) -> Option<String> {\n    match name {".to_string());
    lines.extend(arms);
    lines.push("        _ => None,\n    }\n}".to_string());
    lines.join("\n")
}

fn emit_partial_map_fn(ir: &HtmlIr, partial: &PartialSpec) -> String {
    let ident = sanitize_ident(&partial.name);
    let has_cf = partial_has_content_for(ir, &partial.name);
    if !has_cf && partial.nodes.is_empty() {
        return format!("pub fn render_partial_map_{ident}_into(_locals: &dyn HtmlLocals, _out: &mut String) {{}}\npub fn render_partial_map_{ident}(locals: &impl HtmlLocals) -> String {{\n    let mut out = String::new();\n    render_partial_map_{ident}_into(locals, &mut out);\n    out\n}}");
    }
    if !has_cf {
        if let [TemplateNode::Literal(lit)] = partial.nodes.as_slice() {
            let (out_p, push) = if lit.is_empty() { ("_out", String::new()) } else { ("out", format!("\n    out.push_str({lit:?});\n")) };
            let init = string_init_expr(lit.len());
            return format!("pub fn render_partial_map_{ident}_into(_locals: &dyn HtmlLocals, {out_p}: &mut String) {{{push}}}\npub fn render_partial_map_{ident}(locals: &impl HtmlLocals) -> String {{\n    let mut out = {init};\n    render_partial_map_{ident}_into(locals, &mut out);\n    out\n}}");
        }
    }
    let mut state = MapEmitState::default();
    let slots_mode = if has_cf { SlotTarget::OptMap } else { SlotTarget::None };
    emit_map_nodes(ir, &partial.nodes, EmitMode::Body { target_is_ref: true, slots: slots_mode }, ("partial", &partial.name), "out", &[], 4, &mut state);
    let locals_param = if state.used_locals { "locals" } else { "_locals" };
    let needs_mut = state.lines.iter().any(|l| l.contains("(&mut out,"));
    let out_param = if !state.wrote_target { "_out" } else if needs_mut { "mut out" } else { "out" };
    let init = string_init_expr(static_literal_bytes(&partial.nodes, true));
    let mut lines = Vec::with_capacity(state.lines.len() + 10);
    if has_cf {
        let sp = if state.wrote_slots { "mut slots" } else { "_slots" };
        lines.push(format!("pub fn render_partial_map_{ident}_into_slots({locals_param}: &dyn HtmlLocals, {out_param}: &mut String, {sp}: Option<&mut Vec<(&'static str, String)>>) {{"));
    } else {
        lines.push(format!("pub fn render_partial_map_{ident}_into({locals_param}: &dyn HtmlLocals, {out_param}: &mut String) {{"));
    }
    if state.used_locale {
        lines.push("    let __locale = locals.get_local(\"__locale\").and_then(|s| Locale::from_str_opt(s)).unwrap_or(Locale::DEFAULT);".to_string());
    }
    lines.extend(state.lines);
    if has_cf {
        lines.push(format!("}}\npub fn render_partial_map_{ident}_into(locals: &dyn HtmlLocals, out: &mut String) {{\n    render_partial_map_{ident}_into_slots(locals, out, None);\n}}"));
    } else {
        lines.push("}".to_string());
    }
    lines.push(format!("pub fn render_partial_map_{ident}(locals: &impl HtmlLocals) -> String {{\n    let mut out = {init};\n    render_partial_map_{ident}_into(locals, &mut out);\n    out\n}}"));
    lines.join("\n")
}

fn emit_view_map_fn(ir: &HtmlIr, view: &ViewSpec) -> String {
    let ident = sanitize_ident(&view.name);
    let has_layouts = !ir.layouts.is_empty();
    let mut state = MapEmitState::default();
    let slot_target = if has_layouts && nodes_have_content_for(ir, &view.nodes) { SlotTarget::Map } else { SlotTarget::None };
    emit_map_nodes(ir, &view.nodes, EmitMode::Body { target_is_ref: false, slots: slot_target }, ("view", &view.name), "body", &[], 4, &mut state);
    let layout_param = if has_layouts { "layout_override" } else { "_layout_override" };
    let locals_param = if has_layouts || state.used_locals { "locals" } else { "_locals" };
    let body_mut = if state.wrote_target { "mut " } else { "" };
    let init = string_init_expr(static_literal_bytes(&view.nodes, true));
    let mut lines = Vec::with_capacity(state.lines.len() + 14);
    lines.push(format!("pub fn render_view_{ident}({layout_param}: Option<&str>, {locals_param}: &impl HtmlLocals) -> String {{\n    let {body_mut}body = {init};"));
    let uses_slots = has_layouts && state.wrote_slots;
    if uses_slots {
        let scap = count_content_for_slots(ir, &view.nodes).max(1);
        lines.push(format!("    let mut slots: Vec<(&'static str, String)> = Vec::with_capacity({scap});"));
    }
    if state.used_locale {
        lines.push("    let __locale = locals.get_local(\"__locale\").and_then(|s| Locale::from_str_opt(s)).unwrap_or(Locale::DEFAULT);".to_string());
    }
    lines.extend(state.lines);
    if has_layouts {
        let default_expr = match ir.resolved_layout_name(view) {
            Some(lname) => format!("Some({lname:?})"),
            None => "None".to_string(),
        };
        let slots_arg = if uses_slots { "&slots" } else { "&[]" };
        lines.push(format!("    let effective_layout: Option<&str> = layout_override.or({default_expr});"));
        lines.push("    if let Some(lname) = effective_layout {".to_string());
        lines.push(format!("        if let Some(rendered) = render_named_layout(lname, &body, {slots_arg}, locals) {{"));
        lines.push("            return rendered;".to_string());
        lines.push("        }".to_string());
        lines.push("    }".to_string());
    }
    lines.push("    body\n}".to_string());
    lines.join("\n")
}

fn emit_view_dispatcher(ir: &HtmlIr) -> String {
    if ir.views.is_empty() {
        return "pub fn render_view(\n    _name: &str,\n    _layout_override: Option<&str>,\n    _locals: &impl HtmlLocals,\n) -> Option<String> {\n    None\n}".to_string();
    }
    let mut lines = Vec::with_capacity(ir.views.len() + 8);
    lines.push("pub fn render_view(\n    name: &str,\n    layout_override: Option<&str>,\n    locals: &impl HtmlLocals,\n) -> Option<String> {\n    match name {".to_string());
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
        return "pub fn render_partial(\n    _name: &str,\n    _locals: &impl HtmlLocals,\n) -> Option<String> {\n    None\n}".to_string();
    }
    let mut lines = Vec::with_capacity(ir.partials.len() + 7);
    lines.push("pub fn render_partial(\n    name: &str,\n    locals: &impl HtmlLocals,\n) -> Option<String> {\n    match name {".to_string());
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
    out.push_str(crate::emit_json_loops::HTML_LOCALS_HELPERS);
    out.push('\n');
    out.push_str(crate::emit_json_loops::JSON_LOOP_HELPERS);
    out.push('\n');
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
