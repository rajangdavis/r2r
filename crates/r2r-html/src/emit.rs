use crate::emit_helpers::{
    as_str_ref, build_importmap_html, emit_for_lines_header, emit_for_slice_header,
    emit_image_tag, emit_sanitized_string, loop_meta_bool_expr, loop_meta_str_expr,
    RUNTIME_HELPERS,
};
use crate::emit_tags::{emit_block_tag_close, emit_block_tag_open, emit_signed_helper, estimate_block_tag_bytes, scan_loop_meta_usage_full};
use crate::emit_locales::{emit_locales_module, emit_translate_call_string};
use crate::emit_map::emit_map_views;
use crate::emit_stream::emit_stream_views;
use crate::ir::{sanitize_ident, HtmlIr, LocalSpec, TemplateNode};
use crate::locales::resolve_translation_key;
use crate::template::{is_literal_arg, split_parent_prefix, unquote_literal};
use r2r_core::type_defs::{emit_newtype_rust, emit_tagged_enum_rust};
use r2r_core::types::{ScalarType, Type};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone)]
struct VarBinding {
    ty: Type,
    is_loop_ref: bool,
    rust_ident: String,
}

#[derive(Clone)]
struct LoopFrame {
    item: String,
    binding: VarBinding,
}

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

fn cond_expr(
    cond: &str,
    base_env: &BTreeMap<String, VarBinding>,
    loops: &[LoopFrame],
) -> (String, Option<String>) {
    if cond.starts_with("loop.") {
        let depth = loops.len().saturating_sub(1);
        return (loop_meta_bool_expr(cond, depth).unwrap_or_else(|| "false".into()), None);
    }
    let (climb, rest) = split_parent_prefix(cond);
    if let Some((root, field)) = rest.split_once('.') {
        return match resolve_binding(root, climb, base_env, loops) {
            Some(VarBinding { ty: Type::Struct(_) | Type::Opaque(_), rust_ident, .. }) => {
                (format!("!format!(\"{{:?}}\", {rust_ident}.{field}).is_empty()"), Some(rust_ident.clone()))
            }
            Some(VarBinding { ty: Type::Map(_), rust_ident, .. }) => {
                (format!("{rust_ident}.contains_key({field:?})"), Some(rust_ident.clone()))
            }
            _ => ("!\"\".is_empty()".to_string(), None),
        };
    }
    let binding = resolve_binding(rest, climb, base_env, loops);
    let rust_ident = binding.map(|b| b.rust_ident.as_str()).unwrap_or(rest);
    let expr = match binding.map(|b| &b.ty) {
        Some(Type::Scalar(ScalarType::Bool)) => rust_ident.to_string(),
        Some(Type::Scalar(ScalarType::String)) | Some(Type::List(_)) | Some(Type::Map(_)) => {
            format!("!{rust_ident}.is_empty()")
        }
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
        return (raw.trim().to_string(), None);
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

fn collect_content_for_slots(nodes: &[TemplateNode], slots: &mut BTreeMap<String, Vec<TemplateNode>>) {
    for node in nodes {
        match node {
            TemplateNode::ContentFor { slot, body, .. } => { slots.insert(slot.clone(), body.clone()); }
            TemplateNode::If { then_branch, else_branch, .. }
            | TemplateNode::IfEq { then_branch, else_branch, .. }
            | TemplateNode::IfSound { then_branch, else_branch, .. }
            | TemplateNode::IfAllEmoji { then_branch, else_branch, .. } => {
                collect_content_for_slots(then_branch, slots);
                collect_content_for_slots(else_branch, slots);
            }
            TemplateNode::For { body, .. } | TemplateNode::BlockTag { body, .. } => collect_content_for_slots(body, slots),
            _ => {}
        }
    }
}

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
            TemplateNode::BlockTag { kind, path, attrs, body, .. } => total += estimate_block_tag_bytes(*kind, path, attrs) + estimate_static_bytes(body, yield_nodes, slots),
            _ => {}
        }
    }
    total
}

#[allow(clippy::too_many_arguments)]
fn emit_nodes(
    ir: &HtmlIr,
    nodes: &[TemplateNode],
    yield_nodes: Option<&[TemplateNode]>,
    slots: &BTreeMap<String, Vec<TemplateNode>>,
    base_env: &BTreeMap<String, VarBinding>,
    loops: &[LoopFrame],
    scope: (&str, &str),
    yield_scope: Option<(&str, &str)>,
    indent: usize,
    out: &mut Vec<String>,
    used_params: &mut BTreeSet<String>,
    wrote_out: &mut bool,
) {
    let pad = " ".repeat(indent);
    for node in nodes {
        match node {
            TemplateNode::Literal(lit) if !lit.is_empty() => {
                *wrote_out = true;
                out.push(format!("{pad}out.push_str({lit:?});"));
            }
            TemplateNode::Literal(_) | TemplateNode::ContentFor { .. }
            | TemplateNode::CsrfToken { .. } | TemplateNode::Args { .. } => {}
            TemplateNode::EscapedVar { name, .. } => {
                let (expr, owned, used) = var_as_str_expr(name, base_env, loops);
                if let Some(id) = used { used_params.insert(id); }
                *wrote_out = true;
                out.push(format!("{pad}write_escaped_html(&mut out, {});", as_str_ref(expr, owned)));
            }
            TemplateNode::RawVar { name, .. } => {
                let (expr, owned, used) = var_as_str_expr(name, base_env, loops);
                if let Some(id) = used { used_params.insert(id); }
                *wrote_out = true;
                out.push(format!("{pad}out.push_str({});", as_str_ref(expr, owned)));
            }
            TemplateNode::SanitizedVar { name, .. } => {
                let (expr, owned, used) = var_as_str_expr(name, base_env, loops);
                if let Some(id) = used { used_params.insert(id); }
                *wrote_out = true;
                emit_sanitized_string(ir.options.use_external_sanitizer, None, false, &as_str_ref(expr, owned), "\"\"", "\"\"", "out", &pad, out);
            }
            TemplateNode::SanitizedProfileVar { name, profile, host_var, mentions_var, .. }
            | TemplateNode::EditableProfileVar { name, profile, host_var, mentions_var, .. } => {
                let editable = matches!(node, TemplateNode::EditableProfileVar { .. });
                let (expr, owned, used) = var_as_str_expr(name, base_env, loops);
                if let Some(id) = used { used_params.insert(id); }
                let ext = ir.options.use_external_sanitizer;
                let host_ref = match host_var {
                    Some(h) if ext => {
                        let (e, o, u) = var_as_str_expr(h, base_env, loops);
                        if let Some(id) = u { used_params.insert(id); }
                        as_str_ref(e, o)
                    }
                    _ => "\"\"".to_string(),
                };
                let mentions_ref = match mentions_var {
                    Some(m) if ext => {
                        let (e, o, u) = var_as_str_expr(m, base_env, loops);
                        if let Some(id) = u { used_params.insert(id); }
                        as_str_ref(e, o)
                    }
                    _ => "\"\"".to_string(),
                };
                *wrote_out = true;
                emit_sanitized_string(ext, Some(profile), editable, &as_str_ref(expr, owned), &host_ref, &mentions_ref, "out", &pad, out);
            }
            TemplateNode::AssetPath { logical, .. } => {
                *wrote_out = true;
                out.push(format!("{pad}out.push_str(&asset_path({logical:?}));"));
            }
            TemplateNode::ImageTag { logical, attrs, .. } => {
                *wrote_out = true;
                emit_image_tag(logical, attrs, "out", &pad, false, out, |v| {
                    let (e, o, u) = var_as_str_expr(v, base_env, loops);
                    if let Some(id) = u { used_params.insert(id); }
                    (e, o)
                });
            }
            TemplateNode::ImportmapTags { .. } => {
                *wrote_out = true;
                let html = build_importmap_html(&ir.options);
                out.push(format!("{pad}out.push_str({html:?});"));
            }
            TemplateNode::Yield { .. } => {
                if let Some(inner) = yield_nodes {
                    emit_nodes(ir, inner, None, slots, base_env, loops, yield_scope.unwrap_or(scope), None, indent, out, used_params, wrote_out);
                }
            }
            TemplateNode::YieldSlot { slot, .. } => {
                if let Some(slot_nodes) = slots.get(slot) {
                    emit_nodes(ir, slot_nodes, None, slots, base_env, loops, yield_scope.unwrap_or(scope), None, indent, out, used_params, wrote_out);
                }
            }
            TemplateNode::If { cond, then_branch, else_branch, .. } => {
                let (ce, used) = cond_expr(cond, base_env, loops);
                if let Some(id) = used { used_params.insert(id); }
                out.push(format!("{pad}if {ce} {{"));
                emit_nodes(ir, then_branch, yield_nodes, slots, base_env, loops, scope, yield_scope, indent + 4, out, used_params, wrote_out);
                if !else_branch.is_empty() {
                    out.push(format!("{pad}}} else {{"));
                    emit_nodes(ir, else_branch, yield_nodes, slots, base_env, loops, scope, yield_scope, indent + 4, out, used_params, wrote_out);
                }
                out.push(format!("{pad}}}"));
            }
            TemplateNode::IfEq { var, literal, negated, then_branch, else_branch, .. } => {
                let (expr, owned, used) = var_as_str_expr(var, base_env, loops);
                if let Some(id) = used { used_params.insert(id); }
                let op = if *negated { "!=" } else { "==" };
                let cmp = if owned { format!("{expr}.as_str() {op} {literal:?}") } else { format!("{expr} {op} {literal:?}") };
                out.push(format!("{pad}if {cmp} {{"));
                emit_nodes(ir, then_branch, yield_nodes, slots, base_env, loops, scope, yield_scope, indent + 4, out, used_params, wrote_out);
                if !else_branch.is_empty() {
                    out.push(format!("{pad}}} else {{"));
                    emit_nodes(ir, else_branch, yield_nodes, slots, base_env, loops, scope, yield_scope, indent + 4, out, used_params, wrote_out);
                }
                out.push(format!("{pad}}}"));
            }
            TemplateNode::IfSound { var, profile, then_branch, else_branch, .. } => {
                let cond = if ir.options.use_external_sanitizer {
                    let (expr, owned, used) = var_as_str_expr(var, base_env, loops);
                    if let Some(id) = used { used_params.insert(id); }
                    format!("crate::sanitizer::is_sound_profile_{}({})", sanitize_ident(profile), as_str_ref(expr, owned))
                } else {
                    "false".to_string()
                };
                out.push(format!("{pad}if {cond} {{"));
                emit_nodes(ir, then_branch, yield_nodes, slots, base_env, loops, scope, yield_scope, indent + 4, out, used_params, wrote_out);
                if !else_branch.is_empty() {
                    out.push(format!("{pad}}} else {{"));
                    emit_nodes(ir, else_branch, yield_nodes, slots, base_env, loops, scope, yield_scope, indent + 4, out, used_params, wrote_out);
                }
                out.push(format!("{pad}}}"));
            }
            TemplateNode::IfAllEmoji { var, then_branch, else_branch, .. } => {
                let (expr, owned, used) = var_as_str_expr(var, base_env, loops);
                if let Some(id) = used { used_params.insert(id); }
                let arg = as_str_ref(expr, owned);
                let cond = if ir.options.use_external_sanitizer {
                    format!("crate::sanitizer::is_all_emoji({arg})")
                } else {
                    format!("is_all_emoji_html({arg})")
                };
                out.push(format!("{pad}if {cond} {{"));
                emit_nodes(ir, then_branch, yield_nodes, slots, base_env, loops, scope, yield_scope, indent + 4, out, used_params, wrote_out);
                if !else_branch.is_empty() {
                    out.push(format!("{pad}}} else {{"));
                    emit_nodes(ir, else_branch, yield_nodes, slots, base_env, loops, scope, yield_scope, indent + 4, out, used_params, wrote_out);
                }
                out.push(format!("{pad}}}"));
            }
            TemplateNode::For { item, list, body, .. } => {
                let (climb, rest) = split_parent_prefix(list);
                let list_binding = if !rest.contains('.') { resolve_binding(rest, climb, base_env, loops) } else { None };
                let (is_slice, list_expr, elem_ty, is_loop_ref) = match list_binding {
                    Some(VarBinding { ty: Type::List(inner), rust_ident, .. }) => {
                        used_params.insert(rust_ident.clone());
                        (true, rust_ident.clone(), (**inner).clone(), matches!(**inner, Type::Scalar(ScalarType::String)))
                    }
                    _ => {
                        let (e, _owned, u) = var_as_str_expr(list, base_env, loops);
                        if let Some(id) = u { used_params.insert(id); }
                        (false, e, Type::string(), false)
                    }
                };
                let depth = loops.len();
                let shadows = base_env.contains_key(item) || loops.iter().any(|f| f.item == *item);
                let rust_ident = if shadows { format!("_r2r_loop_{depth}_{item}") } else { item.clone() };
                let usage = scan_loop_meta_usage_full(body);
                let mut inner_loops = loops.to_vec();
                inner_loops.push(LoopFrame { item: item.clone(), binding: VarBinding { ty: elem_ty, is_loop_ref, rust_ident: rust_ident.clone() } });
                let (mut body_lines, mut body_used) = (Vec::new(), BTreeSet::new());
                emit_nodes(ir, body, yield_nodes, slots, base_env, &inner_loops, scope, yield_scope, indent + 4, &mut body_lines, &mut body_used, wrote_out);
                let loop_var = if body_used.remove(&rust_ident) { rust_ident.as_str() } else { "_" };
                used_params.extend(body_used);
                if is_slice {
                    emit_for_slice_header(&pad, &list_expr, loop_var, depth, usage, out);
                } else {
                    emit_for_lines_header(&pad, &list_expr, loop_var, depth, usage, out);
                }
                out.extend(body_lines);
                out.push(format!("{pad}}}"));
            }
            TemplateNode::PartialCall { name, args, .. } => {
                if let Some(partial) = ir.find_partial(name) {
                    let pident = sanitize_ident(name);
                    let call_args: Vec<String> = partial.locals.iter().map(|p| {
                        let raw = args.iter().find(|(k, _)| k == &p.name).map(|(_, v)| v.as_str()).unwrap_or("\"\"");
                        let (arg_expr, used) = partial_arg_expr(raw, &p.ty, base_env, loops);
                        if let Some(id) = used { used_params.insert(id); }
                        arg_expr
                    }).collect();
                    *wrote_out = true;
                    out.push(format!("{pad}out.push_str(&partial_{pident}({}));", call_args.join(", ")));
                }
            }
            TemplateNode::Translate { key, args, .. } => {
                let resolved = resolve_translation_key(scope.0, scope.1, key);
                let mut arg_exprs = BTreeMap::new();
                for (k, raw) in args {
                    let expr = if is_literal_arg(raw) {
                        match unquote_literal(raw) {
                            Some(u) => format!("{u:?}"),
                            None => format!("{:?}", raw.trim()),
                        }
                    } else {
                        let (e, owned, used) = var_as_str_expr(raw, base_env, loops);
                        if let Some(id) = used { used_params.insert(id); }
                        as_str_ref(e, owned)
                    };
                    arg_exprs.insert(k.clone(), expr);
                }
                *wrote_out = true;
                out.push(format!("{pad}{}", emit_translate_call_string(ir, &resolved, "out", "Locale::DEFAULT", &arg_exprs)));
            }
            TemplateNode::SignedHelper { kind, .. } => {
                *wrote_out = true;
                emit_signed_helper(ir, kind, "out", &pad, false, out, |v, as_i64| if as_i64 { let (e, u) = var_as_i64_expr(v, base_env, loops); if let Some(id) = u { used_params.insert(id); } (e, false) } else { let (e, o, u) = var_as_str_expr(v, base_env, loops); if let Some(id) = u { used_params.insert(id); } (e, o) });
            }
            TemplateNode::BlockTag { kind, path, attrs, method, multipart, accept_charset, body, .. } => {
                *wrote_out = true;
                emit_block_tag_open(ir, *kind, path, attrs, method.as_deref(), *multipart, accept_charset.as_deref(), "out", &pad, false, out, |v, as_i64| if as_i64 { let (e, u) = var_as_i64_expr(v, base_env, loops); if let Some(id) = u { used_params.insert(id); } (e, false) } else { let (e, o, u) = var_as_str_expr(v, base_env, loops); if let Some(id) = u { used_params.insert(id); } (e, o) });
                emit_nodes(ir, body, yield_nodes, slots, base_env, loops, scope, yield_scope, indent, out, used_params, wrote_out);
                emit_block_tag_close(*kind, "out", &pad, false, out);
            }
        }
    }
}

fn emit_fn(
    ir: &HtmlIr,
    fn_name: &str,
    locals: &[LocalSpec],
    root_nodes: &[TemplateNode],
    yield_nodes: Option<&[TemplateNode]>,
    scope: (&str, &str),
    yield_scope: Option<(&str, &str)>,
) -> String {
    let mut slots = BTreeMap::new();
    if let Some(yn) = yield_nodes { collect_content_for_slots(yn, &mut slots); }
    let base_env: BTreeMap<String, VarBinding> = locals
        .iter()
        .map(|l| (l.name.clone(), VarBinding { ty: l.ty.clone(), is_loop_ref: false, rust_ident: l.name.clone() }))
        .collect();
    let cap = estimate_static_bytes(root_nodes, yield_nodes, &slots);
    let (mut body_lines, mut used_params, mut wrote_out) = (Vec::new(), BTreeSet::new(), false);
    emit_nodes(ir, root_nodes, yield_nodes, &slots, &base_env, &[], scope, yield_scope, 4, &mut body_lines, &mut used_params, &mut wrote_out);
    let params: Vec<String> = locals.iter().map(|l| {
        let pname = if !used_params.contains(&l.name) { format!("_{}", l.name) } else { l.name.clone() };
        format!("{pname}: {}", l.ty.rust_param_type())
    }).collect();
    let mut_kw = if wrote_out { "mut " } else { "" };
    let init_expr = if cap > 0 { format!("String::with_capacity({cap})") } else { "String::new()".to_string() };
    let mut lines = Vec::with_capacity(body_lines.len() + 4);
    lines.push(format!("pub fn {fn_name}({}) -> String {{", params.join(", ")));
    lines.push(format!("    let {mut_kw}out = {init_expr};"));
    lines.extend(body_lines);
    lines.push("    out".to_string());
    lines.push("}".to_string());
    lines.join("\n")
}

fn emit_asset_digests(ir: &HtmlIr) -> String {
    if ir.options.asset_digests.is_empty() {
        return "pub const ASSET_DIGESTS: &[(&str, &str)] = &[];\n".to_string();
    }
    let mut s = String::from("pub const ASSET_DIGESTS: &[(&str, &str)] = &[\n");
    for (logical, digested) in &ir.options.asset_digests {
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
    if !locales_code.is_empty() {
        out.push_str(&locales_code);
        out.push('\n');
    }
    for te in &ir.tagged_enums {
        out.push_str(&emit_tagged_enum_rust(te));
        out.push_str("\n\n");
    }
    for nt in &ir.newtypes {
        out.push_str(&emit_newtype_rust(nt));
        out.push_str("\n\n");
    }
    for partial in &ir.partials {
        let fn_name = format!("partial_{}", sanitize_ident(&partial.name));
        out.push_str(&emit_fn(ir, &fn_name, &partial.locals, &partial.nodes, None, ("partial", &partial.name), None));
        out.push_str("\n\n");
    }
    for view in &ir.views {
        let fn_name = format!("render_{}", sanitize_ident(&view.name));
        let code = match ir.resolved_layout(view) {
            Some(layout) => {
                let eff = effective_view_locals(&view.locals, &layout.referenced_vars);
                emit_fn(ir, &fn_name, &eff, &layout.nodes, Some(&view.nodes), ("layout", &layout.name), Some(("view", &view.name)))
            }
            None => emit_fn(ir, &fn_name, &view.locals, &view.nodes, None, ("view", &view.name), None),
        };
        out.push_str(&code);
        out.push_str("\n\n");
    }
    out.push_str(&emit_map_views(ir));
    let stream = emit_stream_views(ir);
    if !stream.is_empty() {
        out.push('\n');
        out.push_str(&stream);
    }
    out
}

/// Emits the complete generated crate (`Cargo.toml`, `src/lib.rs`, `src/views.rs`).
pub fn emit_crate(ir: &HtmlIr) -> BTreeMap<String, String> {
    let mut files = BTreeMap::new();
    let cargo_toml = format!(
        "[package]\nname = \"{}\"\nversion = \"{}\"\nedition = \"2021\"\n\n[dependencies]\n",
        ir.name, ir.version
    );
    let lib_rs = "pub mod views;\n\npub use views::*;\n".to_string();
    files.insert("Cargo.toml".to_string(), cargo_toml);
    files.insert("src/lib.rs".to_string(), lib_rs);
    files.insert("src/views.rs".to_string(), emit_views_rs(ir));
    files
}
