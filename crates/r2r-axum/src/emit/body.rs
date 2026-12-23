use crate::ir::{AxumIr, ParamSource, RouteSpec};
use r2r_core::prism_util;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

/// Deterministic constant name for an embedded `file ..., as: :sym` entry.
pub fn embedded_file_const(as_name: &str) -> String {
    let mut out = String::from("EMBEDDED_FILE_");
    for ch in as_name.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_uppercase());
        } else {
            out.push('_');
        }
    }
    out
}

pub(crate) fn rust_str(s: &str) -> String {
    serde_json::to_string(s).unwrap_or_else(|_| "\"\"".to_string())
}

pub(crate) use r2r_core::emit_util::sanitize_local_ident as safe_local_ident;

struct LowerCtx<'a> {
    ir: &'a AxumIr,
    path_params: Vec<String>,
    used_path_params: BTreeSet<String>,
}

struct LoweredBody {
    code: String,
    used_path_params: BTreeSet<String>,
}

/// Emit an Axum route handler function for `route`.
pub fn emit_route_handler(ir: &AxumIr, idx: usize, route: &RouteSpec) -> String {
    let hname = route.handler_name(idx);
    emit_handler_inner(ir, &hname, route)
}

/// Emit the Axum 404 fallback handler `handle_not_found`.
pub fn emit_not_found_handler(ir: &AxumIr, route: &RouteSpec) -> String {
    emit_handler_inner(ir, "handle_not_found", route)
}

fn route_needs_typed_params_lowerer(ir: &AxumIr, route: &RouteSpec) -> bool {
    let Some(ps) = route.params.as_deref().and_then(|p| ir.find_params(p)) else { return false };
    if ps.fields.iter().any(|f| f.is_upload || f.source == ParamSource::Multipart) { return false; }
    ps.fields.iter().any(|f| {
        f.min.is_some() || f.max.is_some() || f.min_length.is_some() || f.max_length.is_some()
            || matches!(f.source, ParamSource::Query | ParamSource::Form | ParamSource::Json | ParamSource::Header)
    })
}

fn route_uses_sql(ir: &AxumIr, route: &RouteSpec) -> bool {
    ir.has_sql()
        && (!ir.cp5c.currents.is_empty()
            || route.body_source.contains("db.")
            || route.body_source.contains("transaction")
            || ir.sql.queries.iter().any(|q| route.body_source.contains(&q.name))
            || ir.sql.executes.iter().any(|e| route.body_source.contains(&e.name))
            || ir.sql.models.iter().any(|m| route.body_source.contains(&m.name) || route.body_source.contains(&m.sti_type_name()) || m.methods.iter().any(|mm| route.body_source.contains(&mm.name)))
            || ir.sql.serializers.iter().any(|s| route.body_source.contains(&s.name)))
}

fn emit_handler_inner(ir: &AxumIr, hname: &str, route: &RouteSpec) -> String {
    if crate::emit::body_t7c::should_use_t7c_lowerer(ir, route) {
        if let Some(t7c_handler) = crate::emit::body_t7c::try_emit_handler(ir, hname, route) {
            return t7c_handler;
        }
    }
    if crate::emit::body_t6::should_use_t6_lowerer(ir, route) {
        if let Some(t6_handler) = crate::emit::body_t6::try_emit_handler(ir, hname, route) {
            return t6_handler;
        }
    }
    if crate::emit::services::should_use_service_lowerer(ir, route) {
        if let Some(svc_handler) = crate::emit::services::try_emit_service_route_handler(ir, hname, route) {
            return svc_handler;
        }
    }
    if route_needs_typed_params_lowerer(ir, route) {
        if let Some(sql_handler) = crate::emit::body_sql::try_emit_handler(ir, hname, route) {
            return sql_handler;
        }
    }
    let prefer_unified = route.body_source.contains("from:") || route.body_source.contains("html(") || (route.body_source.contains("text(") && route.body_source.contains("status:")) || crate::emit::body_bindings::route_uses_bindings(ir, route);
    if prefer_unified {
        if let Some(sql_handler) = crate::emit::body_sql::try_emit_handler(ir, hname, route) {
            return sql_handler;
        }
    }
    if !route_uses_sql(ir, route) && crate::emit::body_web::should_use_web_lowerer(ir, route) {
        if let Some(web_handler) = crate::emit::body_web::try_emit_handler(ir, hname, route) {
            return crate::emit::cp5c_body::inject_method_extractor_if_needed(web_handler);
        }
    }
    let mut out = String::new();
    if let Some(lowered) = lower_route_body(ir, route) {
        let path_params = crate::emit::routes::extract_route_path_params(&route.path);
        if !path_params.is_empty() && !lowered.used_path_params.is_empty() {
            if path_params.len() == 1 {
                let p = &path_params[0];
                let _ = writeln!(
                    out,
                    "pub async fn {hname}(axum::extract::Path(path_{p}): axum::extract::Path<String>) -> axum::response::Response {{"
                );
            } else {
                let names: Vec<String> = path_params
                    .iter()
                    .map(|p| {
                        if lowered.used_path_params.contains(p) {
                            format!("path_{p}")
                        } else {
                            format!("_path_{p}")
                        }
                    })
                    .collect();
                let types = vec!["String"; path_params.len()].join(", ");
                let _ = writeln!(
                    out,
                    "pub async fn {hname}(axum::extract::Path(({})): axum::extract::Path<({types})>) -> axum::response::Response {{",
                    names.join(", ")
                );
            }
        } else {
            let _ = writeln!(out, "pub async fn {hname}() -> axum::response::Response {{");
        }
        out.push_str(&lowered.code);
        if !lowered.code.ends_with('\n') {
            out.push('\n');
        }
        out.push_str("}\n");
    } else if let Some(sql_handler) = crate::emit::body_sql::try_emit_handler(ir, hname, route) {
        return sql_handler;
    } else if let Some(web_handler) = crate::emit::body_web::try_emit_handler(ir, hname, route) {
        return crate::emit::cp5c_body::inject_method_extractor_if_needed(web_handler);
    } else {
        let label = format!("{} {}", route.method.as_upper(), route.path);
        let _ = writeln!(out, "pub async fn {hname}() -> axum::response::Response {{");
        let _ = writeln!(
            out,
            "    axum::response::IntoResponse::into_response({})",
            rust_str(&label)
        );
        out.push_str("}\n");
    }
    out
}

fn lower_route_body(ir: &AxumIr, route: &RouteSpec) -> Option<LoweredBody> {
    if route.body_source.trim().is_empty() {
        return None;
    }
    let wrapped = format!("__r2r_route {}", route.body_source);
    let result = ruby_prism::parse(wrapped.as_bytes());
    if result.errors().next().is_some() {
        return None;
    }
    let program = result.node().as_program_node()?;
    let call = program.statements().body().iter().next()?.as_call_node()?;
    let block = call.block()?.as_block_node()?;
    let stmts_node = block.body()?.as_statements_node()?;
    let stmts: Vec<ruby_prism::Node<'_>> = stmts_node.body().iter().collect();

    let mut ctx = LowerCtx {
        ir,
        path_params: crate::emit::routes::extract_route_path_params(&route.path),
        used_path_params: BTreeSet::new(),
    };
    let mut used_vars = BTreeSet::new();
    let code = lower_statements(&mut ctx, &stmts, &BTreeMap::new(), &mut used_vars, 4)?;
    Some(LoweredBody {
        code,
        used_path_params: ctx.used_path_params,
    })
}

fn lower_statements(
    ctx: &mut LowerCtx<'_>,
    stmts: &[ruby_prism::Node<'_>],
    parent_env: &BTreeMap<String, String>,
    parent_used_vars: &mut BTreeSet<String>,
    indent: usize,
) -> Option<String> {
    if stmts.is_empty() {
        return None;
    }
    let mut env = parent_env.clone();
    let mut local_bindings: Vec<(String, String)> = Vec::new();
    for stmt in &stmts[..stmts.len() - 1] {
        let lvar = stmt.as_local_variable_write_node()?;
        let name = std::str::from_utf8(lvar.name().as_slice()).ok()?.to_string();
        let val = prism_util::as_string(&lvar.value())?;
        env.insert(name.clone(), val.clone());
        local_bindings.retain(|(k, _)| k != &name);
        local_bindings.push((name, val));
    }

    let mut local_used = BTreeSet::new();
    let final_code = lower_response_expr(ctx, &stmts[stmts.len() - 1], &env, &mut local_used, indent)?;

    let local_names: BTreeSet<&str> = local_bindings.iter().map(|(k, _)| k.as_str()).collect();
    for v in &local_used {
        if !local_names.contains(v.as_str()) {
            parent_used_vars.insert(v.clone());
        }
    }

    let pad = " ".repeat(indent);
    let mut out = String::new();
    for (name, val) in &local_bindings {
        if local_used.contains(name) {
            let ident = safe_local_ident(name);
            let _ = writeln!(out, "{pad}let {ident}: &str = {};", rust_str(val));
        }
    }
    out.push_str(&final_code);
    Some(out)
}

fn lower_response_expr(
    ctx: &mut LowerCtx<'_>,
    node: &ruby_prism::Node<'_>,
    env: &BTreeMap<String, String>,
    used_vars: &mut BTreeSet<String>,
    indent: usize,
) -> Option<String> {
    if let Some(case_node) = node.as_case_node() {
        return lower_case_node(ctx, &case_node, env, used_vars, indent);
    }
    let call = node.as_call_node()?;
    if call.receiver().is_some() || call.block().is_some() {
        return None;
    }
    let name = std::str::from_utf8(call.name().as_slice()).ok()?;
    let (pos, kw) = split_call_args(&call)?;
    match name {
        "render" => lower_render_call(ctx, &pos, &kw, env, used_vars, indent),
        "redirect_to" => lower_redirect_call(ctx, &pos, &kw, env, used_vars, indent),
        "text" => lower_text_call(ctx, &pos, &kw, env, used_vars, indent, "text/plain; charset=utf-8"),
        "html" => lower_text_call(ctx, &pos, &kw, env, used_vars, indent, "text/html; charset=utf-8"),
        _ => None,
    }
}

fn lower_case_node(
    ctx: &mut LowerCtx<'_>,
    case_node: &ruby_prism::CaseNode<'_>,
    env: &BTreeMap<String, String>,
    used_vars: &mut BTreeSet<String>,
    indent: usize,
) -> Option<String> {
    let pred = case_node.predicate()?;
    let field = extract_params_subscript(&pred)?;
    if !ctx.path_params.iter().any(|p| p == &field) {
        return None;
    }
    ctx.used_path_params.insert(field.clone());

    let pad = " ".repeat(indent);
    let arm_pad = " ".repeat(indent + 4);
    let mut out = String::new();
    let _ = writeln!(out, "{pad}match path_{field}.as_str() {{");
    for cond in case_node.conditions().iter() {
        let when_node = cond.as_when_node()?;
        let mut pats = Vec::new();
        for c in when_node.conditions().iter() {
            let s = prism_util::as_string(&c)?;
            pats.push(rust_str(&s));
        }
        if pats.is_empty() {
            return None;
        }
        let branch_stmts: Vec<ruby_prism::Node<'_>> = when_node
            .statements()
            .map(|s| s.body().iter().collect())
            .unwrap_or_default();
        let branch_code = lower_statements(ctx, &branch_stmts, env, used_vars, indent + 8)?;
        let _ = writeln!(out, "{arm_pad}{} => {{", pats.join(" | "));
        out.push_str(&branch_code);
        if !branch_code.ends_with('\n') {
            out.push('\n');
        }
        let _ = writeln!(out, "{arm_pad}}}");
    }
    if let Some(else_node) = case_node.else_clause() {
        let else_stmts: Vec<ruby_prism::Node<'_>> = else_node
            .statements()
            .map(|s| s.body().iter().collect())
            .unwrap_or_default();
        let else_code = lower_statements(ctx, &else_stmts, env, used_vars, indent + 8)?;
        let _ = writeln!(out, "{arm_pad}_ => {{");
        out.push_str(&else_code);
        if !else_code.ends_with('\n') {
            out.push('\n');
        }
        let _ = writeln!(out, "{arm_pad}}}");
    } else {
        let _ = writeln!(
            out,
            "{arm_pad}_ => axum::http::StatusCode::NOT_FOUND.into_response(),"
        );
    }
    let _ = write!(out, "{pad}}}");
    Some(out)
}

fn lower_render_call(
    ctx: &mut LowerCtx<'_>,
    pos: &[ruby_prism::Node<'_>],
    kw: &BTreeMap<String, ruby_prism::Node<'_>>,
    env: &BTreeMap<String, String>,
    used_vars: &mut BTreeSet<String>,
    indent: usize,
) -> Option<String> {
    let pad = " ".repeat(indent);
    if let Some(plain_node) = kw.get("plain") {
        let plain_expr = lower_str_expr(ctx, plain_node, env, used_vars, true)?;
        let status = match kw.get("status") {
            Some(n) => parse_status_code(n)?,
            None => 200,
        };
        return Some(format!(
            "{pad}(\n{pad}    axum::http::StatusCode::from_u16({status}).unwrap_or(axum::http::StatusCode::OK),\n{pad}    [(axum::http::header::CONTENT_TYPE, \"text/plain; charset=utf-8\")],\n{pad}    {plain_expr},\n{pad})\n{pad}    .into_response()"
        ));
    }

    if pos.len() != 1 || kw.contains_key("json") || !ctx.ir.has_views() {
        return None;
    }
    let view_name = prism_util::as_symbol_or_string(&pos[0])?;
    let layout_opt = match kw.get("layout") {
        None => "None".to_string(),
        Some(n) if prism_util::as_bool(n) == Some(false) => "Some(\"\")".to_string(),
        Some(n) => format!("Some({})", rust_str(&prism_util::as_symbol_or_string(n)?)),
    };
    let status = match kw.get("status") {
        Some(n) => parse_status_code(n)?,
        None => 200,
    };

    let mut local_entries: Vec<(String, String)> = Vec::new();
    if let Some(locals_node) = kw.get("locals") {
        let elements: Vec<ruby_prism::Node<'_>> = if let Some(h) = locals_node.as_hash_node() {
            h.elements().iter().collect()
        } else if let Some(kh) = locals_node.as_keyword_hash_node() {
            kh.elements().iter().collect()
        } else {
            return None;
        };
        for elem in elements {
            let assoc = elem.as_assoc_node()?;
            let k = prism_util::as_symbol_or_string(&assoc.key())?;
            let v_expr = lower_owned_string_expr(ctx, &assoc.value(), env, used_vars)?;
            local_entries.push((k, v_expr));
        }
    }

    let mut out = String::new();
    let mut_kw = if local_entries.is_empty() { "" } else { "mut " };
    let _ = writeln!(
        out,
        "{pad}let {mut_kw}locals: std::collections::BTreeMap<&str, String> = std::collections::BTreeMap::new();"
    );
    for (k, v_expr) in &local_entries {
        let _ = writeln!(out, "{pad}locals.insert({}, {v_expr});", rust_str(k));
    }
    if ctx.ir.html.find_view(&view_name).is_some() {
        let ident = r2r_html::sanitize_ident(&view_name);
        let _ = writeln!(
            out,
            "{pad}let html = crate::views::render_view_{ident}({layout_opt}, &locals);"
        );
    } else {
        let _ = writeln!(
            out,
            "{pad}let html = crate::views::render_view({}, {layout_opt}, &locals).unwrap_or_default();",
            rust_str(&view_name)
        );
    }
    let _ = write!(
        out,
        "{pad}(axum::http::StatusCode::from_u16({status}).unwrap_or(axum::http::StatusCode::OK), axum::response::Html(html)).into_response()"
    );
    Some(out)
}

fn lower_redirect_call(
    ctx: &mut LowerCtx<'_>,
    pos: &[ruby_prism::Node<'_>],
    kw: &BTreeMap<String, ruby_prism::Node<'_>>,
    env: &BTreeMap<String, String>,
    used_vars: &mut BTreeSet<String>,
    indent: usize,
) -> Option<String> {
    if pos.len() != 1 {
        return None;
    }
    let url_expr = lower_str_expr(ctx, &pos[0], env, used_vars, false)?;
    let status = match kw.get("status") {
        Some(n) => parse_status_code(n)?,
        None => 302,
    };
    let pad = " ".repeat(indent);
    Some(format!(
        "{pad}(\n{pad}    axum::http::StatusCode::from_u16({status}).unwrap_or(axum::http::StatusCode::FOUND),\n{pad}    [(axum::http::header::LOCATION, {url_expr})],\n{pad}    [(axum::http::header::CONTENT_TYPE, \"text/html; charset=utf-8\")],\n{pad}    (),\n{pad})\n{pad}    .into_response()"
    ))
}

fn lower_text_call(
    ctx: &mut LowerCtx<'_>,
    pos: &[ruby_prism::Node<'_>],
    kw: &BTreeMap<String, ruby_prism::Node<'_>>,
    env: &BTreeMap<String, String>,
    used_vars: &mut BTreeSet<String>,
    indent: usize,
    default_ct: &str,
) -> Option<String> {
    if pos.len() != 1 { return None; }
    let body_expr = lower_str_expr(ctx, &pos[0], env, used_vars, true)?;
    let status = match kw.get("status") { Some(n) => parse_status_code(n)?, None => 200 };
    let ct_expr = match kw.get("content_type") { Some(n) => lower_str_expr(ctx, n, env, used_vars, false)?, None => rust_str(default_ct) };
    let pad = " ".repeat(indent);
    Some(format!("{pad}(axum::http::StatusCode::from_u16({status}).unwrap_or(axum::http::StatusCode::OK), [(axum::http::header::CONTENT_TYPE, {ct_expr})], {body_expr}).into_response()"))
}

pub(crate) fn split_call_args<'a>(
    call: &ruby_prism::CallNode<'a>,
) -> Option<(Vec<ruby_prism::Node<'a>>, BTreeMap<String, ruby_prism::Node<'a>>)> {
    let mut pos = Vec::new();
    let mut kw = BTreeMap::new();
    if let Some(args) = call.arguments() {
        for arg in args.arguments().iter() {
            if let Some(kh) = arg.as_keyword_hash_node() {
                for elem in kh.elements().iter() {
                    let assoc = elem.as_assoc_node()?;
                    let key = prism_util::as_symbol_or_string(&assoc.key())?;
                    kw.insert(key, assoc.value());
                }
            } else {
                pos.push(arg);
            }
        }
    }
    Some((pos, kw))
}

fn lower_str_expr(
    ctx: &mut LowerCtx<'_>,
    node: &ruby_prism::Node<'_>,
    env: &BTreeMap<String, String>,
    used_vars: &mut BTreeSet<String>,
    owned_path_param: bool,
) -> Option<String> {
    if let Some(s) = prism_util::as_string(node) {
        return Some(rust_str(&s));
    }
    if let Some(lvar) = node.as_local_variable_read_node() {
        let name = std::str::from_utf8(lvar.name().as_slice()).ok()?;
        if env.contains_key(name) {
            used_vars.insert(name.to_string());
            return Some(safe_local_ident(name));
        }
        return None;
    }
    if let Some(sym) = extract_file_text_sym(node) {
        if ctx.ir.embedded_files.iter().any(|ef| ef.as_name == sym) {
            return Some(embedded_file_const(&sym));
        }
        return None;
    }
    if let Some(field) = extract_params_subscript(node) {
        if ctx.path_params.iter().any(|p| p == &field) {
            ctx.used_path_params.insert(field.clone());
            return if owned_path_param {
                Some(format!("path_{field}.clone()"))
            } else {
                Some(format!("path_{field}.as_str()"))
            };
        }
        return None;
    }
    None
}

fn lower_owned_string_expr(
    ctx: &mut LowerCtx<'_>,
    node: &ruby_prism::Node<'_>,
    env: &BTreeMap<String, String>,
    used_vars: &mut BTreeSet<String>,
) -> Option<String> {
    if let Some(s) = prism_util::as_string(node) {
        return Some(format!("{}.to_string()", rust_str(&s)));
    }
    if let Some(b) = prism_util::as_bool(node) {
        return Some(format!("{}.to_string()", rust_str(if b { "true" } else { "false" })));
    }
    if let Some(n) = prism_util::as_i64(node) {
        return Some(format!("{}.to_string()", rust_str(&n.to_string())));
    }
    if let Some(lvar) = node.as_local_variable_read_node() {
        let name = std::str::from_utf8(lvar.name().as_slice()).ok()?;
        if env.contains_key(name) {
            used_vars.insert(name.to_string());
            return Some(format!("{}.to_string()", safe_local_ident(name)));
        }
        return None;
    }
    if let Some(sym) = extract_file_text_sym(node) {
        if ctx.ir.embedded_files.iter().any(|ef| ef.as_name == sym) {
            return Some(format!("{}.to_string()", embedded_file_const(&sym)));
        }
        return None;
    }
    if let Some(field) = extract_params_subscript(node) {
        if ctx.path_params.iter().any(|p| p == &field) {
            ctx.used_path_params.insert(field.clone());
            return Some(format!("path_{field}.clone()"));
        }
        return None;
    }
    None
}

fn extract_file_text_sym(node: &ruby_prism::Node<'_>) -> Option<String> {
    let call = node.as_call_node()?;
    if call.receiver().is_some() || call.name().as_slice() != b"file_text" {
        return None;
    }
    let args: Vec<ruby_prism::Node<'_>> = call.arguments()?.arguments().iter().collect();
    if args.len() != 1 {
        return None;
    }
    prism_util::as_symbol_or_string(&args[0])
}

pub(crate) fn extract_params_subscript(node: &ruby_prism::Node<'_>) -> Option<String> {
    let call = node.as_call_node()?;
    if call.name().as_slice() != b"[]" {
        return None;
    }
    let recv = call.receiver()?.as_call_node()?;
    if recv.receiver().is_some() || recv.name().as_slice() != b"params" || recv.arguments().is_some() {
        return None;
    }
    let args: Vec<ruby_prism::Node<'_>> = call.arguments()?.arguments().iter().collect();
    if args.len() != 1 {
        return None;
    }
    prism_util::as_symbol_or_string(&args[0])
}

pub(crate) fn parse_status_code(node: &ruby_prism::Node<'_>) -> Option<u16> {
    if let Some(n) = prism_util::as_i64(node) {
        return u16::try_from(n).ok().filter(|&c| (100..=599).contains(&c));
    }
    let sym = prism_util::as_symbol_or_string(node)?;
    match sym.as_str() {
        "ok" => Some(200),
        "created" => Some(201),
        "accepted" => Some(202),
        "no_content" => Some(204),
        "moved_permanently" => Some(301),
        "found" => Some(302),
        "see_other" => Some(303),
        "not_modified" => Some(304),
        "temporary_redirect" => Some(307),
        "permanent_redirect" => Some(308),
        "bad_request" => Some(400),
        "unauthorized" => Some(401),
        "forbidden" => Some(403),
        "not_found" => Some(404),
        "method_not_allowed" => Some(405),
        "not_acceptable" => Some(406),
        "conflict" => Some(409),
        "gone" => Some(410),
        "unprocessable_entity" => Some(422),
        "too_many_requests" => Some(429),
        "internal_server_error" => Some(500),
        "bad_gateway" => Some(502),
        "service_unavailable" => Some(503),
        _ => None,
    }
}
