use crate::emit_helpers::{
    as_str_ref, as_str_slice, build_importmap_html, emit_for_lines_header, emit_for_slice_header,
    emit_image_tag, emit_sanitized_string, loop_meta_bool_expr, loop_meta_str_expr,
    RUNTIME_HELPERS,
};
use crate::emit_tags::{emit_block_tag_close, emit_block_tag_open, emit_signed_helper, estimate_block_tag_bytes, scan_loop_meta_usage_full};
use crate::emit_actionview::{build_cache_key_expr, emit_cache_wrapper, emit_turbo_frame_close, emit_turbo_frame_open, emit_turbo_stream_from, emit_view_helper, FRAGMENT_CACHE_RUNTIME, VIEW_HELPER_RUNTIME};
use crate::emit_form::{emit_form_field, FORM_RUNTIME_HELPERS};
use crate::emit_locales::{emit_localize_call_string, emit_locales_module, emit_translate_call_string};
use crate::emit_map::emit_map_views;
use crate::emit_slots::{collect_slots_ast, count_content_for_slots, emit_slot_insert_lines, nodes_have_partial_content_for, partial_has_content_for};
use crate::emit_stream::emit_stream_views;
use crate::ir::{ir_uses_form_builders, ir_uses_fragment_cache, ir_uses_view_helpers, sanitize_ident, HtmlIr, LocalSpec, TemplateNode};
use crate::locales::resolve_translation_key;
use crate::template::{is_literal_arg, split_parent_prefix, unquote_literal};
use r2r_core::type_defs::{emit_newtype_rust, emit_tagged_enum_rust};
use r2r_core::types::{ScalarType, Type};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone)]
struct VarBinding { ty: Type, is_loop_ref: bool, rust_ident: String }
#[derive(Clone)]
struct LoopFrame { item: String, binding: VarBinding }

fn resolve_binding<'a>(
    root: &str,
    climb: usize,
    base_env: &'a BTreeMap<String, VarBinding>,
    loops: &'a [LoopFrame],
) -> Option<&'a VarBinding> {
    let visible = loops.len().saturating_sub(climb);
    for frame in loops[..visible].iter().rev() {
        if frame.item == root {
            return Some(&frame.binding);
        }
    }
    base_env.get(root)
}

fn var_as_str_expr(
    var: &str,
    base_env: &BTreeMap<String, VarBinding>,
    loops: &[LoopFrame],
) -> (String, bool, Option<String>) {
    if var.starts_with("loop.") {
        let depth = loops.len().saturating_sub(1);
        let (e, owned) = loop_meta_str_expr(var, depth).unwrap_or_else(|| ("\"\"".into(), false));
        return (e, owned, None);
    }
    let (climb, rest) = split_parent_prefix(var);
    if let Some((root, field)) = rest.split_once('.') {
        let binding = resolve_binding(root, climb, base_env, loops);
        return match binding {
            Some(VarBinding { ty: Type::Struct(_) | Type::Opaque(_), rust_ident, .. }) => {
                (format!("{rust_ident}.{field}.to_string()"), true, Some(rust_ident.clone()))
            }
            Some(VarBinding { ty: Type::Map(_), rust_ident, .. }) => (
                format!("{rust_ident}.get({field:?}).map(|v| v.to_string()).unwrap_or_default()"),
                true,
                Some(rust_ident.clone()),
            ),
            _ => ("\"\"".to_string(), false, None),
        };
    }
    match resolve_binding(rest, climb, base_env, loops) {
        Some(VarBinding { ty: Type::Scalar(ScalarType::String), is_loop_ref: false, rust_ident }) => {
            (rust_ident.clone(), false, Some(rust_ident.clone()))
        }
        Some(VarBinding { ty: Type::Scalar(ScalarType::String), is_loop_ref: true, rust_ident }) => {
            (format!("{rust_ident}.as_str()"), false, Some(rust_ident.clone()))
        }
        Some(VarBinding { rust_ident, .. }) => {
            (format!("{rust_ident}.to_string()"), true, Some(rust_ident.clone()))
        }
        None => (format!("{rest}.to_string()"), true, Some(rest.to_string())),
    }
}

fn var_as_i64_expr(var: &str, base_env: &BTreeMap<String, VarBinding>, loops: &[LoopFrame]) -> (String, Option<String>) {
    if var.starts_with("loop.") {
        let d = loops.len().saturating_sub(1);
        return (match var { "loop.index" => format!("(_loop_idx_{d} + 1) as i64"), "loop.index0" => format!("_loop_idx_{d} as i64"), "loop.length" => format!("_loop_len_{d} as i64"), _ => "0i64".into() }, None);
    }
    let (climb, rest) = split_parent_prefix(var);
    if let Some((root, field)) = rest.split_once('.') {
        return match resolve_binding(root, climb, base_env, loops) {
            Some(VarBinding { ty: Type::Struct(_) | Type::Opaque(_), rust_ident, .. }) => (format!("{rust_ident}.{field}.to_string().parse::<i64>().unwrap_or(0)"), Some(rust_ident.clone())),
            Some(VarBinding { ty: Type::Map(_), rust_ident, .. }) => (format!("{rust_ident}.get({field:?}).and_then(|v| v.to_string().parse::<i64>().ok()).unwrap_or(0)"), Some(rust_ident.clone())),
            _ => ("0i64".into(), None),
        };
    }
    if let Some(f) = loops[..loops.len().saturating_sub(climb)].iter().rev().find(|f| f.item == rest) {
        let id = &f.binding.rust_ident;
        return (match f.binding.ty { Type::Scalar(ScalarType::I64) => format!("*{id}"), Type::Scalar(ScalarType::I32) => format!("*{id} as i64"), Type::Scalar(ScalarType::String) => format!("{id}.parse::<i64>().unwrap_or(0)"), _ => format!("{id}.to_string().parse::<i64>().unwrap_or(0)") }, Some(id.clone()));
    }
    match base_env.get(rest) {
        Some(VarBinding { ty: Type::Scalar(ScalarType::I64), rust_ident, .. }) => (rust_ident.clone(), Some(rust_ident.clone())),
        Some(VarBinding { ty: Type::Scalar(ScalarType::I32), rust_ident, .. }) => (format!("{rust_ident} as i64"), Some(rust_ident.clone())),
        Some(VarBinding { ty: Type::Scalar(ScalarType::String), rust_ident, .. }) => (format!("{rust_ident}.parse::<i64>().unwrap_or(0)"), Some(rust_ident.clone())),
        Some(VarBinding { rust_ident, .. }) => (format!("{rust_ident}.to_string().parse::<i64>().unwrap_or(0)"), Some(rust_ident.clone())),
        None => (format!("{rest}.to_string().parse::<i64>().unwrap_or(0)"), Some(rest.into())),
    }
}

fn cond_expr(cond: &str, empty_check: bool, base_env: &BTreeMap<String, VarBinding>, loops: &[LoopFrame]) -> (String, Option<String>) {
    if cond.starts_with("loop.") {
        return (loop_meta_bool_expr(cond, loops.len().saturating_sub(1)).unwrap_or_else(|| "false".into()), None);
    }
    let (climb, rest) = split_parent_prefix(cond);
    if let Some((root, field)) = rest.split_once('.') {
        return match resolve_binding(root, climb, base_env, loops) {
            Some(VarBinding { ty: Type::Struct(_) | Type::Opaque(_), rust_ident, .. }) => {
                let e = if empty_check { format!("{rust_ident}.{field}.is_empty()") } else { format!("!format!(\"{{:?}}\", {rust_ident}.{field}).is_empty()") };
                (e, Some(rust_ident.clone()))
            }
            Some(VarBinding { ty: Type::Map(_), rust_ident, .. }) => {
                let e = if empty_check { format!("{rust_ident}.get({field:?}).map(|v| v.to_string()).unwrap_or_default().is_empty()") } else { format!("{rust_ident}.contains_key({field:?})") };
                (e, Some(rust_ident.clone()))
            }
            _ => (if empty_check { "true" } else { "!\"\".is_empty()" }.to_string(), None),
        };
    }
    let binding = resolve_binding(rest, climb, base_env, loops);
    let rust_ident = binding.map(|b| b.rust_ident.as_str()).unwrap_or(rest);
    if empty_check {
        return match binding.map(|b| &b.ty) {
            Some(Type::Scalar(ScalarType::String)) | Some(Type::List(_)) | Some(Type::Map(_)) | None => (format!("{rust_ident}.is_empty()"), Some(rust_ident.to_string())),
            Some(Type::Opt(inner)) if matches!(inner.as_ref(), Type::Scalar(ScalarType::String) | Type::List(_) | Type::Map(_)) => (format!("{rust_ident}.map_or(true, |v| v.is_empty())"), Some(rust_ident.to_string())),
            Some(Type::Opt(_)) => (format!("{rust_ident}.is_none()"), Some(rust_ident.to_string())),
            Some(Type::Scalar(ScalarType::Bool | ScalarType::I32 | ScalarType::I64 | ScalarType::F64)) => ("false".to_string(), None),
            _ => (format!("{rust_ident}.is_empty()"), Some(rust_ident.to_string())),
        };
    }
    let expr = match binding.map(|b| &b.ty) {
        Some(Type::Scalar(ScalarType::Bool)) => rust_ident.to_string(),
        Some(Type::Scalar(ScalarType::String)) => {
            let s = if binding.is_some_and(|b| b.is_loop_ref) { format!("{rust_ident}.as_str()") } else { rust_ident.to_string() };
            format!("!({s}.is_empty() || {s} == \"false\")")
        }
        Some(Type::List(_)) | Some(Type::Map(_)) => format!("!{rust_ident}.is_empty()"),
        Some(Type::Opt(_)) => format!("{rust_ident}.is_some()"),
        Some(Type::Scalar(ScalarType::I32 | ScalarType::I64)) => format!("{rust_ident} != 0"),
        Some(Type::Scalar(ScalarType::F64)) => format!("{rust_ident} != 0.0"),
        _ => format!("!format!(\"{{:?}}\", {rust_ident}).is_empty()"),
    };
    (expr, Some(rust_ident.to_string()))
}

fn partial_arg_expr(
    raw: &str,
    target_ty: &Type,
    base_env: &BTreeMap<String, VarBinding>,
    loops: &[LoopFrame],
) -> (String, Option<String>) {
    if is_literal_arg(raw) {
        if let Some(unquoted) = unquote_literal(raw) { return (format!("{unquoted:?}"), None); }
        let t = raw.trim();
        if *target_ty == Type::string() {
            return (if t == "false" { "\"\"".to_string() } else { format!("{t:?}") }, None);
        }
        return (t.to_string(), None);
    }
    if raw.starts_with("loop.") {
        let depth = loops.len().saturating_sub(1);
        let (expr, owned) = loop_meta_str_expr(raw, depth).unwrap_or_else(|| ("\"\"".into(), false));
        return (as_str_ref(expr, owned), None);
    }
    let (climb, rest) = split_parent_prefix(raw);
    if let Some((root, field)) = rest.split_once('.') {
        return match resolve_binding(root, climb, base_env, loops) {
            Some(VarBinding { ty: Type::Struct(_) | Type::Opaque(_), rust_ident, .. }) => {
                (format!("{rust_ident}.{field}"), Some(rust_ident.clone()))
            }
            Some(VarBinding { ty: Type::Map(_), rust_ident, .. }) if *target_ty == Type::string() => (
                format!("{rust_ident}.get({field:?}).map(String::as_str).unwrap_or(\"\")"),
                Some(rust_ident.clone()),
            ),
            _ if *target_ty == Type::string() => ("\"\"".to_string(), None),
            _ => ("Default::default()".to_string(), None),
        };
    }
    if let Some(binding) = resolve_binding(rest, climb, base_env, loops) {
        if binding.is_loop_ref && binding.ty == Type::string() && *target_ty == Type::string() {
            return (format!("{}.as_str()", binding.rust_ident), Some(binding.rust_ident.clone()));
        }
        return (binding.rust_ident.clone(), Some(binding.rust_ident.clone()));
    }
    (rest.to_string(), Some(rest.to_string()))
}

#[derive(Clone, Copy)]
enum TypedSlots<'a> { Static(&'a BTreeMap<String, Vec<TemplateNode>>), Map, OptMap, LayoutMap }

#[derive(Default)]
struct TypedEmitState { out: Vec<String>, used_params: BTreeSet<String>, wrote_out: bool, wrote_slots: bool }

fn estimate_static_bytes(
    nodes: &[TemplateNode],
    yield_nodes: Option<&[TemplateNode]>,
    slots: &BTreeMap<String, Vec<TemplateNode>>,
) -> usize {
    let mut total = 0usize;
    for node in nodes {
        match node {
            TemplateNode::Literal(lit) => total += lit.len(),
            TemplateNode::Yield { .. } => {
                if let Some(inner) = yield_nodes { total += estimate_static_bytes(inner, None, slots); }
            }
            TemplateNode::YieldSlot { slot, .. } => {
                if let Some(slot_nodes) = slots.get(slot) { total += estimate_static_bytes(slot_nodes, None, slots); }
            }
            TemplateNode::If { then_branch, else_branch, .. }
            | TemplateNode::IfEq { then_branch, else_branch, .. }
            | TemplateNode::IfSound { then_branch, else_branch, .. }
            | TemplateNode::IfAllEmoji { then_branch, else_branch, .. } => {
                total += estimate_static_bytes(then_branch, yield_nodes, slots)
                    .max(estimate_static_bytes(else_branch, yield_nodes, slots));
            }
            TemplateNode::EscapedVar { .. } | TemplateNode::RawVar { .. } => total += 16,
            TemplateNode::For { body, .. } => total += estimate_static_bytes(body, yield_nodes, slots).saturating_mul(4).min(16_384),
            TemplateNode::BlockTag { kind, path, attrs, body, .. } => total += estimate_block_tag_bytes(*kind, path, attrs) + estimate_static_bytes(body, yield_nodes, slots),
            TemplateNode::TurboFrameTag { body, .. } | TemplateNode::CacheBlock { body, .. } => total += 32 + estimate_static_bytes(body, yield_nodes, slots),
            _ => {}
        }
    }
    total
}

#[allow(clippy::too_many_arguments)]
fn emit_nodes(
    ir: &HtmlIr, nodes: &[TemplateNode], yield_nodes: Option<&[TemplateNode]>, slots: TypedSlots<'_>,
    base_env: &BTreeMap<String, VarBinding>, loops: &[LoopFrame], scope: (&str, &str),
    yield_scope: Option<(&str, &str)>, target: &str, out_is_ref: bool, indent: usize, st: &mut TypedEmitState,
) {
    let pad = " ".repeat(indent);
    for node in nodes {
        match node {
            TemplateNode::Literal(lit) if !lit.is_empty() => { st.wrote_out = true; st.out.push(format!("{pad}{target}.push_str({lit:?});")); }
            TemplateNode::Literal(_) | TemplateNode::CsrfToken { .. } | TemplateNode::Args { .. } => {}
            TemplateNode::ContentFor { slot, body, .. } => if matches!(slots, TypedSlots::Map | TypedSlots::OptMap) {
                let mut sb = TypedEmitState::default();
                emit_nodes(ir, body, None, slots, base_env, loops, scope, None, "_slot_buf", false, indent + 4, &mut sb);
                st.used_params.extend(sb.used_params);
                st.wrote_slots = true;
                let cap = estimate_static_bytes(body, None, &BTreeMap::new());
                let init = if cap > 0 { format!("String::with_capacity({cap})") } else { "String::new()".to_string() };
                let mk = if sb.wrote_out { "mut " } else { "" };
                let is_opt = matches!(slots, TypedSlots::OptMap);
                st.out.push(if is_opt { format!("{pad}if slots.is_some() {{") } else { format!("{pad}{{") });
                st.out.push(format!("{pad}    let {mk}_slot_buf = {init};"));
                st.out.extend(sb.out);
                if is_opt {
                    st.out.push(format!("{pad}    if let Some(_slots_map) = slots.as_deref_mut() {{"));
                    emit_slot_insert_lines("_slots_map", slot, "_slot_buf", &format!("{pad}        "), &mut st.out);
                    st.out.push(format!("{pad}    }}"));
                } else { emit_slot_insert_lines("slots", slot, "_slot_buf", &format!("{pad}    "), &mut st.out); }
                st.out.push(format!("{pad}}}"));
            },
            TemplateNode::EscapedVar { name, .. } => {
                let (expr, owned, used) = var_as_str_expr(name, base_env, loops);
                if let Some(id) = used { st.used_params.insert(id); }
                st.wrote_out = true;
                st.out.push(format!("{pad}write_escaped_html(&mut {target}, {});", as_str_ref(expr, owned)));
            }
            TemplateNode::RawVar { name, .. } => {
                let (expr, owned, used) = var_as_str_expr(name, base_env, loops);
                if let Some(id) = used { st.used_params.insert(id); }
                st.wrote_out = true;
                st.out.push(format!("{pad}{target}.push_str({});", as_str_ref(expr, owned)));
            }
            TemplateNode::SanitizedVar { name, .. } => {
                let (expr, owned, used) = var_as_str_expr(name, base_env, loops);
                if let Some(id) = used { st.used_params.insert(id); }
                st.wrote_out = true;
                emit_sanitized_string(ir.options.use_external_sanitizer, None, false, &as_str_ref(expr, owned), "\"\"", "\"\"", target, &pad, &mut st.out);
            }
            TemplateNode::SanitizedProfileVar { name, profile, host_var, mentions_var, .. }
            | TemplateNode::EditableProfileVar { name, profile, host_var, mentions_var, .. } => {
                let editable = matches!(node, TemplateNode::EditableProfileVar { .. });
                let (expr, owned, used) = var_as_str_expr(name, base_env, loops);
                if let Some(id) = used { st.used_params.insert(id); }
                let ext = ir.options.use_external_sanitizer;
                let host_ref = match host_var { Some(h) if ext => { let (e, o, u) = var_as_str_expr(h, base_env, loops); if let Some(id) = u { st.used_params.insert(id); } as_str_ref(e, o) } _ => "\"\"".to_string() };
                let mentions_ref = match mentions_var { Some(m) if ext => { let (e, o, u) = var_as_str_expr(m, base_env, loops); if let Some(id) = u { st.used_params.insert(id); } as_str_ref(e, o) } _ => "\"\"".to_string() };
                st.wrote_out = true;
                emit_sanitized_string(ext, Some(profile), editable, &as_str_ref(expr, owned), &host_ref, &mentions_ref, target, &pad, &mut st.out);
            }
            TemplateNode::AssetPath { logical, .. } => { st.wrote_out = true; st.out.push(format!("{pad}{target}.push_str(&*asset_path_cow({logical:?}));")); }
            TemplateNode::ImageTag { logical, attrs, .. } => {
                st.wrote_out = true;
                emit_image_tag(logical, attrs, target, &pad, false, &mut st.out, |v| { let (e, o, u) = var_as_str_expr(v, base_env, loops); if let Some(id) = u { st.used_params.insert(id); } (e, o) });
            }
            TemplateNode::ImportmapTags { .. } => { st.wrote_out = true; let html = build_importmap_html(&ir.options); st.out.push(format!("{pad}{target}.push_str({html:?});")); }
            TemplateNode::Yield { .. } => match slots {
                TypedSlots::LayoutMap => { st.wrote_out = true; st.out.push(format!("{pad}{target}.push_str(&_body);")); }
                _ => if let Some(inner) = yield_nodes { emit_nodes(ir, inner, None, slots, base_env, loops, yield_scope.unwrap_or(scope), None, target, out_is_ref, indent, st); }
            },
            TemplateNode::YieldSlot { slot, .. } => match slots {
                TypedSlots::LayoutMap => { st.wrote_out = true; st.out.push(format!("{pad}if let Some((_, _s)) = slots.iter().rev().find(|(k, _)| *k == {slot:?}) {{ {target}.push_str(_s); }}")); }
                TypedSlots::Static(smap) => if let Some(sn) = smap.get(slot) { emit_nodes(ir, sn, None, slots, base_env, loops, yield_scope.unwrap_or(scope), None, target, out_is_ref, indent, st); }
                _ => {}
            },
            TemplateNode::If { cond, empty_check, then_branch, else_branch, .. } => {
                let (ce, used) = cond_expr(cond, *empty_check, base_env, loops);
                if let Some(id) = used { st.used_params.insert(id); }
                st.out.push(format!("{pad}if {ce} {{"));
                emit_nodes(ir, then_branch, yield_nodes, slots, base_env, loops, scope, yield_scope, target, out_is_ref, indent + 4, st);
                if !else_branch.is_empty() { st.out.push(format!("{pad}}} else {{")); emit_nodes(ir, else_branch, yield_nodes, slots, base_env, loops, scope, yield_scope, target, out_is_ref, indent + 4, st); }
                st.out.push(format!("{pad}}}"));
            }
            TemplateNode::IfEq { var, literal, negated, rhs_is_var, then_branch, else_branch, .. } => {
                let (expr, owned, used) = var_as_str_expr(var, base_env, loops);
                if let Some(id) = used { st.used_params.insert(id); }
                let lhs_s = as_str_slice(expr, owned);
                let rhs_s = if *rhs_is_var { let (re, ro, ru) = var_as_str_expr(literal, base_env, loops); if let Some(id) = ru { st.used_params.insert(id); } as_str_slice(re, ro) } else { format!("{literal:?}") };
                let op = if *negated { "!=" } else { "==" };
                st.out.push(format!("{pad}if {lhs_s} {op} {rhs_s} {{"));
                emit_nodes(ir, then_branch, yield_nodes, slots, base_env, loops, scope, yield_scope, target, out_is_ref, indent + 4, st);
                if !else_branch.is_empty() { st.out.push(format!("{pad}}} else {{")); emit_nodes(ir, else_branch, yield_nodes, slots, base_env, loops, scope, yield_scope, target, out_is_ref, indent + 4, st); }
                st.out.push(format!("{pad}}}"));
            }
            TemplateNode::IfSound { var, profile, then_branch, else_branch, .. } => {
                let cond = if ir.options.use_external_sanitizer { let (expr, owned, used) = var_as_str_expr(var, base_env, loops); if let Some(id) = used { st.used_params.insert(id); } format!("crate::sanitizer::is_sound_profile_{}({})", sanitize_ident(profile), as_str_ref(expr, owned)) } else { "false".to_string() };
                st.out.push(format!("{pad}if {cond} {{"));
                emit_nodes(ir, then_branch, yield_nodes, slots, base_env, loops, scope, yield_scope, target, out_is_ref, indent + 4, st);
                if !else_branch.is_empty() { st.out.push(format!("{pad}}} else {{")); emit_nodes(ir, else_branch, yield_nodes, slots, base_env, loops, scope, yield_scope, target, out_is_ref, indent + 4, st); }
                st.out.push(format!("{pad}}}"));
            }
            TemplateNode::IfAllEmoji { var, then_branch, else_branch, .. } => {
                let (expr, owned, used) = var_as_str_expr(var, base_env, loops);
                if let Some(id) = used { st.used_params.insert(id); }
                let arg = as_str_ref(expr, owned);
                let cond = if ir.options.use_external_sanitizer { format!("crate::sanitizer::is_all_emoji({arg})") } else { format!("is_all_emoji_html({arg})") };
                st.out.push(format!("{pad}if {cond} {{"));
                emit_nodes(ir, then_branch, yield_nodes, slots, base_env, loops, scope, yield_scope, target, out_is_ref, indent + 4, st);
                if !else_branch.is_empty() { st.out.push(format!("{pad}}} else {{")); emit_nodes(ir, else_branch, yield_nodes, slots, base_env, loops, scope, yield_scope, target, out_is_ref, indent + 4, st); }
                st.out.push(format!("{pad}}}"));
            }
            TemplateNode::For { item, list, body, .. } => {
                let (climb, rest) = split_parent_prefix(list);
                let list_binding = if !rest.contains('.') { resolve_binding(rest, climb, base_env, loops) } else { None };
                let (is_slice, list_expr, elem_ty, is_loop_ref) = match list_binding {
                    Some(VarBinding { ty: Type::List(inner), rust_ident, .. }) => { st.used_params.insert(rust_ident.clone()); (true, rust_ident.clone(), (**inner).clone(), matches!(**inner, Type::Scalar(ScalarType::String))) }
                    _ => { let (e, _owned, u) = var_as_str_expr(list, base_env, loops); if let Some(id) = u { st.used_params.insert(id); } (false, e, Type::string(), false) }
                };
                let depth = loops.len();
                let shadows = base_env.contains_key(item) || loops.iter().any(|f| f.item == *item);
                let rust_ident = if shadows { format!("_r2r_loop_{depth}_{item}") } else { item.clone() };
                let usage = scan_loop_meta_usage_full(body);
                let mut inner_loops = loops.to_vec();
                inner_loops.push(LoopFrame { item: item.clone(), binding: VarBinding { ty: elem_ty, is_loop_ref, rust_ident: rust_ident.clone() } });
                let mut bs = TypedEmitState::default();
                emit_nodes(ir, body, yield_nodes, slots, base_env, &inner_loops, scope, yield_scope, target, out_is_ref, indent + 4, &mut bs);
                let loop_var = if bs.used_params.remove(&rust_ident) { rust_ident.as_str() } else { "_" };
                st.used_params.extend(bs.used_params); st.wrote_out |= bs.wrote_out; st.wrote_slots |= bs.wrote_slots;
                if is_slice { emit_for_slice_header(&pad, &list_expr, loop_var, depth, usage, &mut st.out); } else { emit_for_lines_header(&pad, &list_expr, loop_var, depth, usage, &mut st.out); }
                st.out.extend(bs.out); st.out.push(format!("{pad}}}"));
            }
            TemplateNode::PartialCall { name, args, .. } => if let Some(partial) = ir.find_partial(name) {
                let pident = sanitize_ident(name);
                let mut call_args: Vec<String> = partial.locals.iter().map(|p| {
                    let raw = args.iter().find(|(k, _)| k == &p.name).map(|(_, v)| v.as_str()).unwrap_or("\"\"");
                    let (arg_expr, used) = partial_arg_expr(raw, &p.ty, base_env, loops);
                    if let Some(id) = used { st.used_params.insert(id); }
                    arg_expr
                }).collect();
                st.wrote_out = true;
                call_args.push(if out_is_ref { target.to_string() } else { format!("&mut {target}") });
                let fn_suf = match slots {
                    TypedSlots::Map if partial_has_content_for(ir, name) => { st.wrote_slots = true; call_args.push("Some(&mut slots)".into()); "_into_slots" }
                    TypedSlots::OptMap if partial_has_content_for(ir, name) => { st.wrote_slots = true; call_args.push("slots.as_deref_mut()".into()); "_into_slots" }
                    _ => "_into",
                };
                st.out.push(format!("{pad}partial_{pident}{fn_suf}({});", call_args.join(", ")));
            },
            TemplateNode::Translate { key, args, .. } => {
                let resolved = resolve_translation_key(scope.0, scope.1, key);
                let mut arg_exprs = BTreeMap::new();
                let mut count_i64 = None;
                for (k, raw) in args {
                    if k == "count" {
                        count_i64 = Some(if let Ok(n) = raw.trim().parse::<i64>() { format!("{n}i64") } else if let Some(u) = unquote_literal(raw) { format!("{}i64", u.trim().parse::<i64>().unwrap_or(0)) } else { let (e, u) = var_as_i64_expr(raw, base_env, loops); if let Some(id) = u { st.used_params.insert(id); } e });
                    }
                    let expr = if is_literal_arg(raw) { match unquote_literal(raw) { Some(u) => format!("{u:?}"), None => format!("{:?}", raw.trim()) } }
                        else { let (e, owned, used) = var_as_str_expr(raw, base_env, loops); if let Some(id) = used { st.used_params.insert(id); } as_str_ref(e, owned) };
                    arg_exprs.insert(k.clone(), expr);
                }
                st.wrote_out = true;
                st.out.push(format!("{pad}{}", emit_translate_call_string(ir, &resolved, target, "Locale::DEFAULT", &arg_exprs, count_i64.as_deref())));
            }
            TemplateNode::Localize { expr, format, .. } => {
                let val = if is_literal_arg(expr) { match unquote_literal(expr) { Some(u) => format!("{u:?}"), None => format!("{:?}", expr.trim()) } }
                    else { let (e, o, u) = var_as_str_expr(expr, base_env, loops); if let Some(id) = u { st.used_params.insert(id); } as_str_ref(e, o) };
                st.wrote_out = true;
                st.out.push(format!("{pad}{}", emit_localize_call_string(target, "Locale::DEFAULT", &val, format)));
            }
            TemplateNode::SignedHelper { kind, .. } => {
                st.wrote_out = true;
                emit_signed_helper(ir, kind, target, &pad, false, &mut st.out, |v, as_i64| if as_i64 { let (e, u) = var_as_i64_expr(v, base_env, loops); if let Some(id) = u { st.used_params.insert(id); } (e, false) } else { let (e, o, u) = var_as_str_expr(v, base_env, loops); if let Some(id) = u { st.used_params.insert(id); } (e, o) });
            }
            TemplateNode::BlockTag { kind, path, attrs, method, multipart, accept_charset, form_ctx, body, .. } => {
                st.wrote_out = true;
                let csrf_e = form_ctx.as_ref().and_then(|_| ["__csrf_token", "csrf_token"].into_iter().find(|k| base_env.contains_key(*k)).map(|k| { let (e, o, u) = var_as_str_expr(k, base_env, loops); if let Some(id) = u { st.used_params.insert(id); } as_str_ref(e, o) }));
                emit_block_tag_open(ir, *kind, path, attrs, method.as_deref(), *multipart, accept_charset.as_deref(), form_ctx.as_ref(), csrf_e.as_deref(), target, &pad, false, &mut st.out, |v, as_i64| if as_i64 { let (e, u) = var_as_i64_expr(v, base_env, loops); if let Some(id) = u { st.used_params.insert(id); } (e, false) } else { let (e, o, u) = var_as_str_expr(v, base_env, loops); if let Some(id) = u { st.used_params.insert(id); } (e, o) });
                emit_nodes(ir, body, yield_nodes, slots, base_env, loops, scope, yield_scope, target, out_is_ref, indent, st);
                emit_block_tag_close(*kind, target, &pad, false, &mut st.out);
            }
            TemplateNode::FormField { kind, field, scope: fscope, model, errors_var, arg, options, attrs, .. } => {
                st.wrote_out = true;
                let ek = errors_var.as_deref().filter(|k| base_env.contains_key(*k)).or_else(|| ["__errors_json", "errors"].into_iter().find(|k| base_env.contains_key(*k)));
                let err_j = if let Some(k) = ek { let (e, o, u) = var_as_str_expr(k, base_env, loops); if let Some(id) = u { st.used_params.insert(id); } as_str_ref(e, o) } else { "\"\"".into() };
                emit_form_field(ir, *kind, field, fscope.as_deref(), model.as_deref(), &err_j, arg.as_deref(), options, attrs, target, &pad, false, &mut st.out, |v, i| if i { let (e, u) = var_as_i64_expr(v, base_env, loops); if let Some(id) = u { st.used_params.insert(id); } (e, false) } else { let (e, o, u) = var_as_str_expr(v, base_env, loops); if let Some(id) = u { st.used_params.insert(id); } (e, o) });
            }
            TemplateNode::ViewHelper { kind, args, kwargs, .. } => {
                st.wrote_out = true;
                let dom_v = (*kind == crate::ir::ViewHelperKind::DomId && !is_literal_arg(&args[0])).then(|| { let rec = &args[0]; let (c, r) = split_parent_prefix(rec); let p = if !r.contains('.') && matches!(resolve_binding(r, c, base_env, loops), Some(VarBinding { ty: Type::Struct(_) | Type::Opaque(_) | Type::Map(_), .. })) { format!("{rec}.id") } else { rec.clone() }; let (e, o, u) = var_as_str_expr(&p, base_env, loops); if let Some(id) = u { st.used_params.insert(id); } as_str_ref(e, o) });
                emit_view_helper(*kind, args, kwargs, dom_v.as_deref(), target, &pad, false, &mut st.out, |v, _| { let (e, o, u) = var_as_str_expr(v, base_env, loops); if let Some(id) = u { st.used_params.insert(id); } (e, o) });
            }
            TemplateNode::TurboFrameTag { id_expr, id_is_dom_id, dom_id_prefix, attrs, body, .. } => {
                st.wrote_out = true;
                let dom_v = (*id_is_dom_id && !is_literal_arg(id_expr)).then(|| { let (c, r) = split_parent_prefix(id_expr); let p = if !r.contains('.') && matches!(resolve_binding(r, c, base_env, loops), Some(VarBinding { ty: Type::Struct(_) | Type::Opaque(_) | Type::Map(_), .. })) { format!("{id_expr}.id") } else { id_expr.clone() }; let (e, o, u) = var_as_str_expr(&p, base_env, loops); if let Some(id) = u { st.used_params.insert(id); } as_str_ref(e, o) });
                emit_turbo_frame_open(ir, id_expr, *id_is_dom_id, dom_id_prefix.as_deref(), dom_v.as_deref(), attrs, target, &pad, false, &mut st.out, |v, _| { let (e, o, u) = var_as_str_expr(v, base_env, loops); if let Some(id) = u { st.used_params.insert(id); } (e, o) });
                emit_nodes(ir, body, yield_nodes, slots, base_env, loops, scope, yield_scope, target, out_is_ref, indent, st);
                emit_turbo_frame_close(target, &pad, false, &mut st.out);
            }
            TemplateNode::TurboStreamFrom { channel, .. } => {
                st.wrote_out = true;
                emit_turbo_stream_from(channel, target, &pad, false, &mut st.out, |v, _| { let (e, o, u) = var_as_str_expr(v, base_env, loops); if let Some(id) = u { st.used_params.insert(id); } (e, o) });
            }
            TemplateNode::CacheBlock { key, expires_in, skip_digest, body, .. } => {
                st.wrote_out = true;
                let kexpr = build_cache_key_expr(scope.1, key, *skip_digest, body, |v, _| { let (e, o, u) = var_as_str_expr(v, base_env, loops); if let Some(id) = u { st.used_params.insert(id); } (e, o) });
                let mut cb = TypedEmitState::default();
                emit_nodes(ir, body, yield_nodes, slots, base_env, loops, scope, yield_scope, "__cache_buf", false, indent + 8, &mut cb);
                st.used_params.extend(cb.used_params); st.wrote_slots |= cb.wrote_slots;
                emit_cache_wrapper(&kexpr, *expires_in, target, &pad, false, cb.wrote_out, cb.out, &mut st.out);
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn emit_fn(
    ir: &HtmlIr, fn_name: &str, locals: &[LocalSpec], root_nodes: &[TemplateNode],
    yield_nodes: Option<&[TemplateNode]>, scope: (&str, &str), yield_scope: Option<(&str, &str)>, emit_into: bool,
) -> String {
    let base_env: BTreeMap<String, VarBinding> = locals.iter()
        .map(|l| (l.name.clone(), VarBinding { ty: l.ty.clone(), is_loop_ref: false, rust_ident: l.name.clone() })).collect();
    let empty = BTreeMap::new();
    if !emit_into {
        if let Some(yn) = yield_nodes {
            if nodes_have_partial_content_for(ir, yn) {
                let (mut bst, mut ost) = (TypedEmitState::default(), TypedEmitState::default());
                emit_nodes(ir, yn, None, TypedSlots::Map, &base_env, &[], yield_scope.unwrap_or(scope), None, "_body", false, 4, &mut bst);
                emit_nodes(ir, root_nodes, None, TypedSlots::LayoutMap, &base_env, &[], scope, None, "out", false, 4, &mut ost);
                let used: BTreeSet<String> = bst.used_params.union(&ost.used_params).cloned().collect();
                let params: Vec<String> = locals.iter().map(|l| format!("{}: {}", if !used.contains(&l.name) { format!("_{}", l.name) } else { l.name.clone() }, l.ty.rust_param_type())).collect();
                let bcap = estimate_static_bytes(yn, None, &empty);
                let ocap = estimate_static_bytes(root_nodes, None, &empty);
                let binit = if bcap > 0 { format!("String::with_capacity({bcap})") } else { "String::new()".to_string() };
                let oinit = if ocap > 0 { format!("String::with_capacity({ocap})") } else { "String::new()".to_string() };
                let bmut = if bst.wrote_out { "mut " } else { "" };
                let omut = if ost.wrote_out { "mut " } else { "" };
                let slots_decl = if bst.wrote_slots {
                    let scap = count_content_for_slots(ir, yn).max(1);
                    format!("let mut slots: Vec<(&'static str, String)> = Vec::with_capacity({scap});")
                } else {
                    "let slots: &[(&'static str, String)] = &[];".to_string()
                };
                let mut lines = vec![format!("pub fn {fn_name}({}) -> String {{\n    let {bmut}_body = {binit};\n    {slots_decl}", params.join(", "))];
                lines.extend(bst.out);
                lines.push(format!("    let {omut}out = {oinit};"));
                lines.extend(ost.out);
                lines.push("    out\n}".to_string());
                return lines.join("\n");
            }
        }
    }
    let has_cf = emit_into && partial_has_content_for(ir, scope.1);
    let mut slots = BTreeMap::new();
    if let Some(yn) = yield_nodes { collect_slots_ast(ir, yn, &mut slots); }
    let cap = estimate_static_bytes(root_nodes, yield_nodes, &slots);
    let mut st = TypedEmitState::default();
    let sm = if has_cf { TypedSlots::OptMap } else { TypedSlots::Static(&slots) };
    emit_nodes(ir, root_nodes, yield_nodes, sm, &base_env, &[], scope, yield_scope, "out", emit_into, 4, &mut st);
    let params: Vec<String> = locals.iter().map(|l| format!("{}: {}", if !st.used_params.contains(&l.name) { format!("_{}", l.name) } else { l.name.clone() }, l.ty.rust_param_type())).collect();
    let init_expr = if cap > 0 { format!("String::with_capacity({cap})") } else { "String::new()".to_string() };
    if emit_into {
        let needs_mut = st.out.iter().any(|l| { let t = l.trim_start(); !t.starts_with("out.push_str(") && !t.starts_with("if ") && l.contains("(&mut out,") });
        let out_p = if !st.wrote_out { "_out" } else if needs_mut { "mut out" } else { "out" };
        let mut into_p: Vec<String> = params.into_iter().chain(std::iter::once(format!("{out_p}: &mut String"))).collect();
        let wrap_p: Vec<String> = locals.iter().map(|l| format!("{}: {}", l.name, l.ty.rust_param_type())).collect();
        let wrap_a: Vec<String> = locals.iter().map(|l| l.name.clone()).chain(std::iter::once("&mut out".into())).collect();
        if has_cf {
            let sp = if st.wrote_slots { "mut slots" } else { "_slots" };
            into_p.push(format!("{sp}: Option<&mut Vec<(&'static str, String)>>"));
            let wi_p: Vec<String> = wrap_p.iter().cloned().chain(std::iter::once("out: &mut String".into())).collect();
            let wi_a: Vec<String> = locals.iter().map(|l| l.name.clone()).chain(["out".into(), "None".into()]).collect();
            let mut lines = vec![format!("pub fn {fn_name}_into_slots({}) {{", into_p.join(", "))];
            lines.extend(st.out);
            lines.push(format!("}}\npub fn {fn_name}_into({}) {{\n    {fn_name}_into_slots({});\n}}\npub fn {fn_name}({}) -> String {{\n    let mut out = {init_expr};\n    {fn_name}_into({});\n    out\n}}", wi_p.join(", "), wi_a.join(", "), wrap_p.join(", "), wrap_a.join(", ")));
            return lines.join("\n");
        }
        let mut lines = vec![format!("pub fn {fn_name}_into({}) {{", into_p.join(", "))];
        lines.extend(st.out);
        lines.push(format!("}}\npub fn {fn_name}({}) -> String {{\n    let mut out = {init_expr};\n    {fn_name}_into({});\n    out\n}}", wrap_p.join(", "), wrap_a.join(", ")));
        return lines.join("\n");
    }
    let mut_kw = if st.wrote_out { "mut " } else { "" };
    let mut lines = vec![format!("pub fn {fn_name}({}) -> String {{\n    let {mut_kw}out = {init_expr};", params.join(", "))];
    lines.extend(st.out);
    lines.push("    out\n}".to_string());
    lines.join("\n")
}

fn emit_asset_digests(ir: &HtmlIr) -> String {
    if ir.options.asset_digests.is_empty() {
        return "pub const ASSET_DIGESTS: &[(&str, &str)] = &[];\n".to_string();
    }
    let mut entries: Vec<(&str, &str)> = ir.options.asset_digests.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
    entries.sort_by_key(|&(k, _)| k);
    entries.dedup_by_key(|entry| entry.0);
    let mut s = String::from("pub const ASSET_DIGESTS: &[(&str, &str)] = &[\n");
    for (logical, digested) in entries {
        s.push_str(&format!("    ({logical:?}, {digested:?}),\n"));
    }
    s.push_str("];\n");
    s
}

fn effective_view_locals(view_locals: &[LocalSpec], layout_vars: &BTreeSet<String>) -> Vec<LocalSpec> {
    let mut out = view_locals.to_vec();
    let existing: BTreeSet<&str> = view_locals.iter().map(|l| l.name.as_str()).collect();
    for var in layout_vars {
        if !existing.contains(var.as_str()) {
            out.push(LocalSpec { name: var.clone(), ty: Type::string(), explicit_type: false, line: 1 });
        }
    }
    out
}

/// Emits zero-dependency, warning-free Rust view rendering code (`src/views.rs`).
pub fn emit_views_rs(ir: &HtmlIr) -> String {
    let mut out = String::from(RUNTIME_HELPERS);
    out.push('\n');
    out.push_str(&emit_asset_digests(ir));
    out.push('\n');
    let locales_code = emit_locales_module(ir);
    if !locales_code.is_empty() { out.push_str(&locales_code); out.push('\n'); }
    if ir_uses_form_builders(ir) { out.push_str(FORM_RUNTIME_HELPERS); out.push('\n'); }
    if ir_uses_view_helpers(ir) { out.push_str(VIEW_HELPER_RUNTIME); out.push('\n'); }
    if ir_uses_fragment_cache(ir) { out.push_str(FRAGMENT_CACHE_RUNTIME); out.push('\n'); }
    for te in &ir.tagged_enums { out.push_str(&emit_tagged_enum_rust(te)); out.push_str("\n\n"); }
    for nt in &ir.newtypes { out.push_str(&emit_newtype_rust(nt)); out.push_str("\n\n"); }
    for partial in &ir.partials {
        let fn_name = format!("partial_{}", sanitize_ident(&partial.name));
        out.push_str(&emit_fn(ir, &fn_name, &partial.locals, &partial.nodes, None, ("partial", &partial.name), None, true));
        out.push_str("\n\n");
    }
    for view in &ir.views {
        let fn_name = format!("render_{}", sanitize_ident(&view.name));
        let code = match ir.resolved_layout(view) {
            Some(layout) => {
                let eff = effective_view_locals(&view.locals, &layout.referenced_vars);
                emit_fn(ir, &fn_name, &eff, &layout.nodes, Some(&view.nodes), ("layout", &layout.name), Some(("view", &view.name)), false)
            }
            None => emit_fn(ir, &fn_name, &view.locals, &view.nodes, None, ("view", &view.name), None, false),
        };
        out.push_str(&code);
        out.push_str("\n\n");
    }
    out.push_str(&emit_map_views(ir));
    let stream = emit_stream_views(ir);
    if !stream.is_empty() { out.push('\n'); out.push_str(&stream); }
    out
}

/// Emits the complete generated crate (`Cargo.toml`, `src/lib.rs`, `src/views.rs`).
pub fn emit_crate(ir: &HtmlIr) -> BTreeMap<String, String> {
    let mut files = BTreeMap::new();
    let cargo_toml = format!("[package]\nname = \"{}\"\nversion = \"{}\"\nedition = \"2021\"\n\n[dependencies]\n", ir.name, ir.version);
    let lib_rs = "pub mod views;\n\npub use views::*;\n".to_string();
    files.insert("Cargo.toml".to_string(), cargo_toml);
    files.insert("src/lib.rs".to_string(), lib_rs);
    files.insert("src/views.rs".to_string(), emit_views_rs(ir));
    files
}
