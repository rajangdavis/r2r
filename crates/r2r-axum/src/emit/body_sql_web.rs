use crate::emit::body::{parse_status_code, rust_str, split_call_args};
use crate::emit::body_http;
use crate::emit::body_sql_expr::{lower_expr, lower_json_expr, Expr, SqlLowerCtx, VarType};
use crate::ir::{ParamFieldSpec, ParamSource, ParamsSpec};
use r2r_core::prism_util;
use r2r_core::types::ScalarType;
use std::collections::BTreeMap;
use std::fmt::Write as _;

/// Returns true when params mixes path/header fields with query/form/json or multiple serde sources.
pub(crate) fn params_have_split(p: &ParamsSpec) -> bool {
    let has_non_serde = p.fields.iter().any(|f| matches!(f.source, ParamSource::Path | ParamSource::Header));
    let serde_sources = [ParamSource::Query, ParamSource::Form, ParamSource::Json]
        .iter()
        .filter(|&&s| p.fields.iter().any(|f| f.source == s))
        .count();
    let other_upload = p.fields.iter().any(|f| f.is_upload && f.source != ParamSource::Path);
    !other_upload && ((has_non_serde && serde_sources > 0) || serde_sources > 1)
}

/// Returns true when any non-upload param field declares runtime validation checks.
pub(crate) fn params_has_checks(p: &ParamsSpec) -> bool {
    !p.fields.iter().any(|f| f.is_upload || f.source == ParamSource::Multipart)
        && p.fields.iter().any(|f| {
            f.min.is_some() || f.max.is_some() || f.min_length.is_some() || f.max_length.is_some()
        })
}

/// Deterministic auxiliary serde struct name for the non-path fields of one source.
pub(crate) fn split_params_type(name: &str, source: ParamSource) -> Option<String> {
    let tag = match source {
        ParamSource::Query => "Query",
        ParamSource::Form => "Form",
        ParamSource::Json => "Json",
        _ => return None,
    };
    Some(format!("__{tag}{name}"))
}

pub(crate) fn split_params_fields<'a>(
    p: &'a ParamsSpec,
    source: ParamSource,
) -> Vec<&'a ParamFieldSpec> {
    p.fields.iter().filter(|f| f.source == source).collect()
}

/// Detects a session[:key] or flash[:key] subscript read.
pub(crate) fn bag_subscript(node: &ruby_prism::Node<'_>) -> Option<(&'static str, String)> {
    let call = node.as_call_node()?;
    if call.name().as_slice() != b"[]" {
        return None;
    }
    let recv = call.receiver()?.as_call_node()?;
    if recv.receiver().is_some() || recv.arguments().is_some() {
        return None;
    }
    let rname = recv.name().as_slice();
    let bag = if rname == b"session" {
        "session"
    } else if rname == b"flash" {
        "flash"
    } else {
        return None;
    };
    let args: Vec<ruby_prism::Node<'_>> = call.arguments()?.arguments().iter().collect();
    if args.len() != 1 {
        return None;
    }
    Some((bag, prism_util::as_symbol_or_string(&args[0])?))
}

pub(crate) fn lower_string_expr(
    ctx: &mut SqlLowerCtx<'_>,
    node: &ruby_prism::Node<'_>,
    env: &BTreeMap<String, VarType>,
) -> Option<String> {
    let expr = lower_expr(ctx, node, env)?;
    Some(match expr.ty {
        VarType::Scalar(ScalarType::String) => {
            if expr.is_str_lit {
                format!("({}).to_string()", expr.code)
            } else {
                format!("({}).clone()", expr.code)
            }
        }
        VarType::OptScalar(ScalarType::String) => {
            format!("({}).clone().unwrap_or_default()", expr.code)
        }
        VarType::OptScalar(_) => {
            format!("({}).map(|v| v.to_string()).unwrap_or_default()", expr.code)
        }
        VarType::Scalar(_) | VarType::U64 => format!("({}).to_string()", expr.code),
        VarType::Nil => "String::new()".to_string(),
        _ => return None,
    })
}

/// Lower a Ruby truthiness predicate to a Rust bool expression.
pub(crate) fn lower_cond_expr(
    ctx: &mut SqlLowerCtx<'_>,
    node: &ruby_prism::Node<'_>,
    env: &BTreeMap<String, VarType>,
) -> Option<Expr> {
    if let Some(stale) = crate::emit::body_web::body_fresh::lower_stale_sql_cond(ctx, node, env) {
        return Some(stale);
    }
    let expr = lower_expr(ctx, node, env)?;
    let code = match &expr.ty {
        VarType::Scalar(ScalarType::Bool) => expr.code.clone(),
        VarType::OptScalar(_) | VarType::OptRecord(_) | VarType::OptModelRow { .. } => {
            format!("({}).is_some()", expr.code)
        }
        VarType::Scalar(ScalarType::String)
        | VarType::ListRecord(_)
        | VarType::ListModelRow { .. } => format!("!({}).is_empty()", expr.code),
        VarType::Scalar(_) | VarType::U64 => format!("({}) != 0", expr.code),
        _ => return None,
    };
    Some(Expr { code, ty: VarType::Scalar(ScalarType::Bool), is_str_lit: false })
}

/// Lower session/flash writes and reset_session statements.
pub(crate) fn lower_web_stmt(
    ctx: &mut SqlLowerCtx<'_>,
    node: &ruby_prism::Node<'_>,
    env: &BTreeMap<String, VarType>,
    indent: usize,
) -> Option<String> {
    let pad = " ".repeat(indent);
    let call = node.as_call_node()?;
    if let Some(recv) = call.receiver().and_then(|r| r.as_call_node()) {
        if recv.receiver().is_none() && recv.arguments().is_none() {
            let rname = std::str::from_utf8(recv.name().as_slice()).ok()?;
            let cname = std::str::from_utf8(call.name().as_slice()).ok()?;
            let (pos, _) = split_call_args(&call)?;
            if rname == "session" && cname == "[]=" && pos.len() == 2 {
                let key = prism_util::as_symbol_or_string(&pos[0])?;
                let val = lower_string_expr(ctx, &pos[1], env)?;
                ctx.uses_headers = true;
                ctx.uses_session = true;
                ctx.session_dirty = true;
                ctx.uses_bag = true;
                return Some(format!("{pad}__session.set({}, {val});", rust_str(&key)));
            }
            if rname == "session" && cname == "delete" && pos.len() == 1 {
                let key = prism_util::as_symbol_or_string(&pos[0])?;
                ctx.uses_headers = true;
                ctx.uses_session = true;
                ctx.session_dirty = true;
                ctx.uses_bag = true;
                return Some(format!("{pad}__session.delete({});", rust_str(&key)));
            }
            if rname == "flash" && cname == "[]=" && pos.len() == 2 {
                let key = prism_util::as_symbol_or_string(&pos[0])?;
                let val = lower_string_expr(ctx, &pos[1], env)?;
                ctx.uses_headers = true;
                ctx.uses_flash = true;
                ctx.uses_bag = true;
                return Some(format!("{pad}__flash.set_next({}, {val});", rust_str(&key)));
            }
        }
    }
    if call.receiver().is_none() && call.block().is_none() {
        if call.name().as_slice() == b"reset_session" {
            ctx.uses_headers = true;
            ctx.uses_session = true;
            ctx.session_dirty = true;
            ctx.uses_bag = true;
            return Some(format!("{pad}__session.reset();"));
        }
        if call.name().as_slice() == b"headers" {
            let (pos, kw) = split_call_args(&call)?;
            let pairs = crate::emit::cp5c_body::collect_header_pairs(&pos, &kw, &mut |n| lower_string_expr(ctx, n, env))?;
            ctx.uses_bag = true;
            let lines: Vec<String> = pairs.into_iter().map(|(k, v)| format!("{pad}__web_bag.set_header({k}, {v});")).collect();
            return Some(lines.join("\n"));
        }
        if call.name().as_slice() == b"etag" {
            return crate::emit::body_web::body_fresh::lower_etag_stmt(ctx, node, env, indent);
        }
    }
    None
}

/// Lower web response statements (`head`, `redirect_to`, `text`, `send_file`, `send_data`, turbo/partial/headers `render`).
pub(crate) fn lower_web_response(
    ctx: &mut SqlLowerCtx<'_>,
    call: &ruby_prism::CallNode<'_>,
    env: &BTreeMap<String, VarType>,
    indent: usize,
) -> Option<String> {
    if call.receiver().is_some() || call.block().is_some() { return None; }
    let name = std::str::from_utf8(call.name().as_slice()).ok()?;
    let (pos, kw) = split_call_args(call)?;
    let pad = " ".repeat(indent);
    if name == "send_file" {
        return Some(format!("{pad}{}", body_http::lower_send_file_call(call, &mut |n| lower_string_expr(ctx, n, env))?));
    }
    if name == "send_data" {
        return Some(format!("{pad}{}", body_http::lower_send_data_call(call, &mut |n| lower_string_expr(ctx, n, env))?));
    }
    let resp = match name {
        "head" => {
            let code_expr = match pos.first() {
                None => "204".to_string(),
                Some(arg) => match parse_status_code(arg) {
                    Some(c) => c.to_string(),
                    None => {
                        let e = lower_expr(ctx, arg, env)?;
                        if !matches!(e.ty, VarType::Scalar(ScalarType::I64 | ScalarType::I32) | VarType::U64) { return None; }
                        format!("u16::try_from({}).unwrap_or(204)", crate::emit::body_sql_expr::coerce_to_scalar(&e, ScalarType::I64))
                    }
                },
            };
            format!("axum::http::StatusCode::from_u16({code_expr}).unwrap_or(axum::http::StatusCode::NO_CONTENT).into_response()")
        }
        "redirect_to" if pos.len() == 1 => {
            let url = lower_string_expr(ctx, &pos[0], env)?;
            let status = kw.get("status").and_then(parse_status_code).unwrap_or(302);
            let mut pre = String::new();
            for fkey in ["notice", "alert"] {
                if let Some(fnode) = kw.get(fkey) {
                    let val = lower_string_expr(ctx, fnode, env)?;
                    ctx.uses_headers = true; ctx.uses_flash = true; ctx.uses_bag = true;
                    let _ = write!(pre, "__flash.set_next({}, {val}); ", rust_str(fkey));
                }
            }
            let core = format!("(axum::http::StatusCode::from_u16({status}).unwrap_or(axum::http::StatusCode::FOUND), [(axum::http::header::LOCATION, {url})], [(axum::http::header::CONTENT_TYPE, \"text/html; charset=utf-8\")], ()).into_response()");
            if pre.is_empty() { core } else { format!("{{ {pre}{core} }}") }
        }
        "text" if pos.len() == 1 => {
            let body = lower_string_expr(ctx, &pos[0], env)?;
            let status = match kw.get("status") { Some(n) => parse_status_code(n)?, None => 200 };
            let ct = match kw.get("content_type") { Some(n) => lower_string_expr(ctx, n, env)?, None => format!("{}.to_string()", rust_str("text/plain; charset=utf-8")) };
            format!("(axum::http::StatusCode::from_u16({status}).unwrap_or(axum::http::StatusCode::OK), [(axum::http::header::CONTENT_TYPE, {ct})], {body}).into_response()")
        }
        "html" if pos.len() == 1 => {
            let body = lower_string_expr(ctx, &pos[0], env)?;
            let status = match kw.get("status") { Some(n) => parse_status_code(n)?, None => 200 };
            let ct = match kw.get("content_type") { Some(n) => lower_string_expr(ctx, n, env)?, None => format!("{}.to_string()", rust_str("text/html; charset=utf-8")) };
            format!("(axum::http::StatusCode::from_u16({status}).unwrap_or(axum::http::StatusCode::OK), [(axum::http::header::CONTENT_TYPE, {ct})], {body}).into_response()")
        }
        "render" => {
            let status = kw.get("status").and_then(parse_status_code).unwrap_or(200);
            if let Some(ts_n) = kw.get("turbo_stream") {
                body_http::lower_turbo_stream_render(status, &lower_string_expr(ctx, ts_n, env)?)
            } else if let Some(xml_n) = kw.get("xml") {
                let body = lower_string_expr(ctx, xml_n, env)?;
                let ct = match kw.get("content_type") { Some(c) => Some(lower_string_expr(ctx, c, env)?), None => None };
                crate::emit::body_web::body_format::lower_xml_render(&format!("{status}_u16"), body, ct)
            } else if kw.contains_key("headers") && kw.contains_key("plain") {
                let body = lower_string_expr(ctx, kw.get("plain")?, env)?;
                format!("(axum::http::StatusCode::from_u16({status}).unwrap_or(axum::http::StatusCode::OK), [(axum::http::header::CONTENT_TYPE, \"text/plain; charset=utf-8\")], {body}).into_response()")
            } else if kw.contains_key("json") && (kw.contains_key("content_type") || kw.contains_key("headers")) {
                let payload = lower_json_expr(ctx, kw.get("json")?, env)?;
                if let Some(ct_n) = kw.get("content_type") {
                    let ct = lower_string_expr(ctx, ct_n, env)?;
                    format!("(axum::http::StatusCode::from_u16({status}).unwrap_or(axum::http::StatusCode::OK), [(axum::http::header::CONTENT_TYPE, {ct})], serde_json::to_string(&({payload})).unwrap_or_default()).into_response()")
                } else {
                    format!("(axum::http::StatusCode::from_u16({status}).unwrap_or(axum::http::StatusCode::OK), axum::Json({payload})).into_response()")
                }
            } else if !kw.contains_key("json") && (kw.contains_key("from") || kw.contains_key("partial") || kw.contains_key("content_type")) {
                lower_sql_view_render_ext(ctx, &pos, &kw, status, env)?
            } else {
                return None;
            }
        }
        _ => return None,
    };
    let final_resp = if let Some(hnode) = kw.get("headers") {
        body_http::lower_response_headers_wrap(&resp, hnode, &mut |n| lower_string_expr(ctx, n, env))?
    } else {
        resp
    };
    Some(format!("{pad}{final_resp}"))
}

fn lower_sql_view_render_ext(
    ctx: &mut SqlLowerCtx<'_>,
    pos: &[ruby_prism::Node<'_>],
    kw: &BTreeMap<String, ruby_prism::Node<'_>>,
    status: u16,
    env: &BTreeMap<String, VarType>,
) -> Option<String> {
    if !ctx.ir.has_views() { return None; }
    let is_partial = kw.contains_key("partial");
    let view_node = kw.get("partial").or_else(|| kw.get("html")).or_else(|| pos.first())?;
    let view_name = prism_util::as_symbol_or_string(view_node)?;
    let layout_opt = if is_partial {
        "None".to_string()
    } else {
        match kw.get("layout") {
            None => "None".to_string(),
            Some(n) if prism_util::as_bool(n) == Some(false) => "Some(\"\")".to_string(),
            Some(n) => format!("Some({})", rust_str(&prism_util::as_symbol_or_string(n)?)),
        }
    };
    let from_expr = match kw.get("from") {
        Some(fnode) => Some(lower_expr(ctx, fnode, env)?),
        None => None,
    };
    let mut explicit_pairs = Vec::new();
    if let Some(lnode) = kw.get("locals") {
        let elems: Vec<_> = if let Some(h) = lnode.as_hash_node() { h.elements().iter().collect() }
        else if let Some(kh) = lnode.as_keyword_hash_node() { kh.elements().iter().collect() }
        else { return None; };
        for e in elems {
            let a = e.as_assoc_node()?;
            let key = prism_util::as_symbol_or_string(&a.key())?;
            let val = lower_string_expr(ctx, &a.value(), env)?;
            explicit_pairs.push((key, val));
        }
    }
    let ident = r2r_html::sanitize_ident(&view_name);
    let call_html = match (is_partial, ctx.ir.html.find_partial(&view_name).is_some(), ctx.ir.html.find_view(&view_name).is_some()) {
        (true, true, _) => format!("crate::views::render_partial_map_{ident}(&locals)"),
        (true, false, _) => format!("crate::views::render_partial({}, &locals).unwrap_or_default()", rust_str(&view_name)),
        (false, _, true) => format!("crate::views::render_view_{ident}({layout_opt}, &locals)"),
        (false, true, false) => format!("crate::views::render_partial_map_{ident}(&locals)"),
        (false, false, false) => format!("crate::views::render_view({}, {layout_opt}, &locals).unwrap_or_default()", rust_str(&view_name)),
    };
    let resp_tail = match kw.get("content_type") {
        Some(ct_n) => format!("let html = {call_html}; (axum::http::StatusCode::from_u16({status}).unwrap_or(axum::http::StatusCode::OK), [(axum::http::header::CONTENT_TYPE, {})], html).into_response()", lower_string_expr(ctx, ct_n, env)?),
        None => format!("let html = {call_html}; (axum::http::StatusCode::from_u16({status}).unwrap_or(axum::http::StatusCode::OK), axum::response::Html(html)).into_response()"),
    };
    if let Some(ref e) = from_expr {
        if let VarType::Record(ref rec_name) = e.ty {
            if let Some(rec) = ctx.ir.sql.records.iter().find(|r| r.name == *rec_name) {
                if let Some(blk) = body_http::build_record_locals_block(&e.code, rec, &explicit_pairs, &resp_tail) {
                    return Some(blk);
                }
            }
        }
    }
    let inserts: Vec<String> = explicit_pairs.iter().map(|(k, v)| format!("locals.insert({}, {v});", rust_str(k))).collect();
    let from_val = from_expr.map(|e| format!("serde_json::to_value(&({})).unwrap_or(serde_json::Value::Null)", e.code));
    Some(body_http::build_locals_block(from_val.as_deref(), &inserts, &resp_tail))
}

/// Build the Axum extractor list, splitting mixed path/header + query/form/json params.
pub(crate) fn build_extractors(ctx: &SqlLowerCtx<'_>) -> Option<Vec<String>> {
    let mut extractors: Vec<String> = Vec::new();
    let chk = ctx.pspec.is_some_and(params_has_checks);
    let has_src = |s| ctx.pspec.is_some_and(|ps| ps.fields.iter().any(|f| f.source == s));
    if ctx.uses_db {
        extractors.push("axum::extract::State(db): axum::extract::State<std::sync::Arc<crate::db::DbHandle>>".to_string());
    }
    if ctx.uses_headers || (chk && has_src(ParamSource::Header)) {
        extractors.push("headers: axum::http::HeaderMap".to_string());
    }
    let need_path = !ctx.path_params.is_empty() && (!ctx.used_path_params.is_empty() || (chk && has_src(ParamSource::Path)));
    if need_path {
        let path_types: Vec<&'static str> = ctx.path_params.iter().map(|p| {
            crate::emit::body_sql_ext::effective_path_param_type(ctx, p).as_rust()
        }).collect();
        if ctx.path_params.len() == 1 {
            extractors.push(format!("axum::extract::Path(path_{}): axum::extract::Path<{}>", ctx.path_params[0], path_types[0]));
        } else {
            let names: Vec<String> = ctx.path_params.iter().map(|p| {
                let used = ctx.used_path_params.contains(p) || (chk && ctx.pspec.is_some_and(|ps| ps.fields.iter().any(|f| f.name == *p && f.source == ParamSource::Path)));
                if used { format!("path_{p}") } else { format!("_path_{p}") }
            }).collect();
            extractors.push(format!("axum::extract::Path(({})): axum::extract::Path<({})>", names.join(", "), path_types.join(", ")));
        }
    }
    let split = ctx.pspec.map(params_have_split).unwrap_or(false);
    for (needed, src, wrap, var) in [
        (ctx.uses_query_params || (chk && has_src(ParamSource::Query)), ParamSource::Query, "axum::extract::Query", "query_params"),
        (ctx.uses_form_params || (chk && has_src(ParamSource::Form)), ParamSource::Form, "axum::Form", "form_params"),
        (ctx.uses_json_params || (chk && has_src(ParamSource::Json)), ParamSource::Json, "axum::Json", "json_params"),
    ] {
        if needed {
            let ps = ctx.pspec?;
            let ty = if split { split_params_type(&ps.name, src)? } else { ps.name.clone() };
            extractors.push(format!("{wrap}({var}): {wrap}<{ty}>"));
        }
    }
    Some(extractors)
}

fn emit_header_and_check_prelude(out: &mut String, ps: &ParamsSpec, body_code: &str, chk: bool) {
    for f in ps.fields.iter().filter(|f| f.source == ParamSource::Header) {
        if !chk && !body_code.contains(&format!("header_{}", f.name)) { continue; }
        let dash = f.name.replace('_', "-");
        let raw = if dash != f.name {
            format!("headers.get({}).or_else(|| headers.get({})).and_then(|v| v.to_str().ok())", rust_str(&dash), rust_str(&f.name))
        } else {
            format!("headers.get({}).and_then(|v| v.to_str().ok())", rust_str(&f.name))
        };
        let ty = f.ty.as_rust();
        if f.optional {
            if f.ty == ScalarType::String {
                let _ = writeln!(out, "    let header_{}: Option<String> = {raw}.map(str::to_string);", f.name);
            } else {
                let _ = writeln!(out, "    let header_{}: Option<{ty}> = {raw}.and_then(|s| s.trim().parse::<{ty}>().ok());", f.name);
            }
        } else if f.ty == ScalarType::String {
            let _ = writeln!(out, "    let header_{}: String = match {raw} {{ Some(v) => v.to_string(), None => return (axum::http::StatusCode::BAD_REQUEST, axum::Json(serde_json::json!({{ \"error\": {} }}))).into_response() }};", f.name, rust_str(&format!("missing header {dash}")));
        } else {
            let _ = writeln!(out, "    let header_{}: {ty} = match {raw}.and_then(|s| s.trim().parse::<{ty}>().ok()) {{ Some(v) => v, None => return (axum::http::StatusCode::BAD_REQUEST, axum::Json(serde_json::json!({{ \"error\": {} }}))).into_response() }};", f.name, rust_str(&format!("invalid header {dash}")));
        }
    }
    if !chk { return; }
    let split = params_have_split(ps);
    let only_src = |s| !split && ps.fields.iter().all(|f| f.source == s);
    if only_src(ParamSource::Query) {
        out.push_str("    let __param_errs = query_params.check();\n");
    } else if only_src(ParamSource::Form) {
        out.push_str("    let __param_errs = form_params.check();\n");
    } else if only_src(ParamSource::Json) {
        out.push_str("    let __param_errs = json_params.check();\n");
    } else {
        let inits: Vec<String> = ps.fields.iter().map(|f| {
            let src = match f.source {
                ParamSource::Path => format!("path_{}.clone()", f.name),
                ParamSource::Header => format!("header_{}.clone()", f.name),
                ParamSource::Query => format!("query_params.{}.clone()", f.name),
                ParamSource::Form => format!("form_params.{}.clone()", f.name),
                ParamSource::Json => format!("json_params.{}.clone()", f.name),
                ParamSource::Multipart => String::new(),
            };
            format!("{}: {src}", f.name)
        }).collect();
        let _ = writeln!(out, "    let __param_errs = {} {{ {} }}.check();", ps.name, inits.join(", "));
    }
    out.push_str("    if !__param_errs.is_empty() { return (axum::http::StatusCode::UNPROCESSABLE_ENTITY, axum::Json(serde_json::json!({ \"errors\": __param_errs }))).into_response(); }\n");
}

/// Assemble the handler with the web prelude / response-bag commit wrapper when needed.
pub(crate) fn assemble_handler(
    hname: &str,
    ctx: &SqlLowerCtx<'_>,
    body_code: &str,
) -> Option<String> {
    let mut extractors = build_extractors(ctx)?;
    if body_code.contains("uri.query()") && !extractors.iter().any(|e| e.starts_with("uri:")) {
        let pos = usize::from(ctx.uses_db);
        extractors.insert(pos, "uri: axum::http::Uri".to_string());
    }
    if (body_code.contains("method == axum::http::Method::") || body_code.contains("&method")) && !extractors.iter().any(|e| e.starts_with("method:")) {
        let pos = usize::from(ctx.uses_db);
        extractors.insert(pos, "method: axum::http::Method".to_string());
    }
    let mut out = String::new();
    let _ = writeln!(
        out,
        "pub async fn {hname}({}) -> axum::response::Response {{",
        extractors.join(", ")
    );
    if let Some(ps) = ctx.pspec {
        emit_header_and_check_prelude(&mut out, ps, body_code, params_has_checks(ps));
    }
    if ctx.uses_session {
        let m = if ctx.session_dirty { "mut " } else { "" };
        let _ = writeln!(
            out,
            "    let {m}__session = crate::web_runtime::SessionStore::from_headers(&headers);"
        );
    }
    if ctx.uses_flash {
        out.push_str("    let mut __flash = crate::web_runtime::FlashStore::from_headers(&headers);\n");
    }
    if ctx.uses_bag {
        out.push_str("    let mut __web_bag = crate::web_runtime::WebResponseBag::new();\n");
    }
    let wrap = ctx.session_dirty || ctx.uses_flash || ctx.uses_bag;
    if wrap {
        out.push_str("    let __res = async {\n");
    }
    out.push_str(body_code);
    if !body_code.ends_with('\n') {
        out.push('\n');
    }
    if wrap {
        out.push_str("    }.await;\n");
        if ctx.session_dirty {
            out.push_str("    __session.commit(&mut __web_bag);\n");
        }
        if ctx.uses_flash {
            out.push_str("    __flash.commit(&mut __web_bag);\n");
        }
        out.push_str("    __web_bag.apply(__res)\n");
    }
    out.push_str("}\n");
    Some(out)
}
/// Lower ternary or `if ... else ... end` expression in value position.
pub(crate) fn try_lower_if_expr(
    ctx: &mut SqlLowerCtx<'_>,
    if_node: &ruby_prism::IfNode<'_>,
    env: &BTreeMap<String, VarType>,
) -> Option<Expr> {
    let cond = lower_cond_expr(ctx, &if_node.predicate(), env)?;
    let mut t_it = if_node.statements()?.body().iter();
    let t_node = t_it.next()?;
    if t_it.next().is_some() { return None; }
    let mut e_it = if_node.subsequent()?.as_else_node()?.statements()?.body().iter();
    let e_node = e_it.next()?;
    if e_it.next().is_some() { return None; }
    let te = lower_expr(ctx, &t_node, env)?;
    let ee = lower_expr(ctx, &e_node, env)?;
    let (tc, ec, ty) = if te.ty == VarType::Scalar(ScalarType::String) || ee.ty == VarType::Scalar(ScalarType::String) {
        (crate::emit::body_sql_expr::coerce_to_scalar(&te, ScalarType::String), crate::emit::body_sql_expr::coerce_to_scalar(&ee, ScalarType::String), VarType::Scalar(ScalarType::String))
    } else if te.ty == ee.ty {
        (te.code, ee.code, te.ty)
    } else {
        return None;
    };
    Some(Expr {
        code: format!("(if {} {{ {tc} }} else {{ {ec} }})", crate::emit::body_sql_expr::strip_outer_parens(&cond.code)),
        ty,
        is_str_lit: false,
    })
}

/// Lower `.first`/`.last` on record/model/scalar lists and safe-navigation `&.field` on optional rows.
pub(crate) fn try_lower_list_or_safe_nav(
    ctx: &SqlLowerCtx<'_>,
    recv: &Expr,
    op: &str,
    safe_nav: bool,
) -> Option<Expr> {
    if !safe_nav && matches!(op, "first" | "last") {
        let ty = match &recv.ty {
            VarType::ListRecord(r) => VarType::OptRecord(r.clone()),
            VarType::ListModelRow { model, assoc } => VarType::OptModelRow { model: model.clone(), assoc: assoc.clone() },
            VarType::ListScalar(s) => VarType::OptScalar(*s),
            _ => return None,
        };
        return Some(Expr { code: format!("{}.{op}().cloned()", recv.code), ty, is_str_lit: false });
    }
    if !safe_nav { return None; }
    let (field_ty, optional) = match &recv.ty {
        VarType::OptRecord(rec_name) => {
            let rec = ctx.ir.sql.records.iter().find(|r| r.name == *rec_name)?;
            let f = rec.fields.iter().find(|f| f.name == op)?;
            (f.ty, f.optional)
        }
        VarType::OptModelRow { model, .. } => {
            let m = ctx.ir.sql.models.iter().find(|m| m.name == *model)?;
            let tbl = r2r_sql::model_table(m, ctx.ir.sql.schema.as_ref())?;
            let f = r2r_sql::table_to_record_fields(tbl).into_iter().find(|f| f.name == op)?;
            (f.ty, f.optional)
        }
        _ => return None,
    };
    let fid = r2r_sql::rust_field_ident(op);
    let access = if field_ty == ScalarType::String { format!("__v.{fid}.clone()") } else { format!("__v.{fid}") };
    let meth = if optional { "and_then" } else { "map" };
    Some(Expr {
        code: format!("{}.as_ref().{meth}(|__v| {access})", recv.code),
        ty: VarType::OptScalar(field_ty),
        is_str_lit: false,
    })
}

/// Lower single- or multi-statement `.map { |m| ... }` block body returning a JSON value.
pub(crate) fn lower_map_block_body(
    ctx: &mut SqlLowerCtx<'_>,
    stmts: &[ruby_prism::Node<'_>],
    env: &mut BTreeMap<String, VarType>,
) -> Option<String> {
    let last = stmts.last()?;
    if stmts.len() == 1 {
        return lower_json_expr(ctx, last, env);
    }
    let mut lets = Vec::new();
    for s in &stmts[..stmts.len() - 1] {
        let w = s.as_local_variable_write_node()?;
        let vname = std::str::from_utf8(w.name().as_slice()).ok()?.to_string();
        let val = lower_expr(ctx, &w.value(), env)?;
        let ident = crate::emit::body::safe_local_ident(&vname);
        lets.push(format!("let {ident} = {};", val.code));
        env.insert(vname, val.ty);
    }
    let tail = lower_json_expr(ctx, last, env)?;
    Some(format!("{{ {} {tail} }}", lets.join(" ")))
}

