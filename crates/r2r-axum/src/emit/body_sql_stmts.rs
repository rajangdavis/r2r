//! CP6b unified SQL+Web statement, control-flow, render, redirect, cookie, broadcast, attach, later, each, respond_to, and begin..rescue lowering.

use crate::emit::body::{parse_status_code, rust_str, safe_local_ident, split_call_args};
use crate::emit::body_http;
use crate::emit::body_sql::{lower_block, DeferredQuery};
use crate::emit::body_sql_expr::{coerce_to_scalar, extract_nil_check, lower_expr, lower_json_expr, strip_outer_parens, Expr, SqlLowerCtx, VarType};
use crate::emit::body_sql_ext::{not_found_response_expr, set_in_rescue_unique, with_route_meta};
use crate::emit::body_sql_rails::{lower_json_payload_str, try_lower_bare_sql_call, try_lower_rails_call};
use crate::emit::body_sql_web::{lower_cond_expr, lower_string_expr, params_has_checks};
use crate::emit::body_web_rails::RAILS_PERMANENT_MAX_AGE_SECS;
use crate::ir::ParamSource;
use r2r_core::prism_util;
use r2r_core::types::ScalarType;
use std::collections::BTreeMap;
use std::fmt::Write as _;

fn normalize_cookie_format(raw: &str) -> &'static str { match raw.to_ascii_lowercase().as_str() { "rails7" | "rails" => "rails7", _ => "hmac" } }
pub(crate) fn lower_status_u16(ctx: &mut SqlLowerCtx<'_>, node: &ruby_prism::Node<'_>, env: &BTreeMap<String, VarType>) -> Option<String> {
    if let Some(c) = parse_status_code(node) { return Some(format!("{c}_u16")); }
    let e = lower_expr(ctx, node, env)?;
    matches!(e.ty, VarType::Scalar(ScalarType::I64 | ScalarType::I32) | VarType::U64).then(|| format!("u16::try_from({}).unwrap_or(200)", coerce_to_scalar(&e, ScalarType::I64)))
}
fn lower_join_stream(ctx: &mut SqlLowerCtx<'_>, pos: &[ruby_prism::Node<'_>], kw: &BTreeMap<String, ruby_prism::Node<'_>>, env: &BTreeMap<String, VarType>) -> Option<String> {
    crate::emit::body_sql_rt::lower_join_stream_with_app(ctx, pos, kw, env)
}

/// Lower non-final CP6b/Rails statements (`@ivar =`, cookies, broadcasts, attach, purge, later, each, begin..rescue, raise, bare calls).
pub(crate) fn lower_rails_non_final_stmt<'a>(
    ctx: &mut SqlLowerCtx<'_>,
    stmt: &ruby_prism::Node<'a>,
    _rest: &[ruby_prism::Node<'a>],
    env: &mut BTreeMap<String, VarType>,
    deferred: &mut BTreeMap<String, DeferredQuery<'a>>,
    indent: usize,
) -> Option<String> {
    let pad = " ".repeat(indent);
    if let Some(iv) = stmt.as_instance_variable_write_node() {
        let raw = std::str::from_utf8(iv.name().as_slice()).ok()?;
        let bare = raw.strip_prefix('@').unwrap_or(raw);
        let ident = format!("__ivar_{}", safe_local_ident(bare));
        let expr = lower_expr(ctx, &iv.value(), env)?;
        let already = env.contains_key(raw);
        let non_copy = !expr.is_str_lit && !matches!(expr.ty, VarType::Scalar(ScalarType::I64 | ScalarType::I32 | ScalarType::F64 | ScalarType::Bool) | VarType::U64 | VarType::Unit | VarType::Nil);
        let need_clone = non_copy && (iv.value().as_local_variable_read_node().is_some() || iv.value().as_call_node().is_some_and(|c| c.receiver().is_some() && c.arguments().is_none() && c.block().is_none()));
        env.insert(raw.to_string(), expr.ty);
        let rhs_raw = strip_outer_parens(&expr.code);
        let rhs_owned = if need_clone { format!("({rhs_raw}).clone()") } else { rhs_raw.to_string() };
        let rhs = rhs_owned.as_str();
        return if already { Some(format!("{pad}{ident} = {rhs};\n")) } else { Some(format!("{pad}let mut {ident} = {rhs};\n")) };
    }
    if let Some(begin_n) = stmt.as_begin_node() {
        return lower_begin_rescue(ctx, &begin_n, env, deferred, indent, false);
    }
    let call = stmt.as_call_node()?;
    let cname = std::str::from_utf8(call.name().as_slice()).ok()?;
    if call.receiver().is_some() {
        if matches!(cname, "find_each" | "in_batches") && call.block().is_some() { return crate::emit::body_model_r2::try_lower_find_batch_stmt(ctx, &call, env, deferred, indent); }
        if cname == "each" && call.arguments().is_none() && call.block().is_some() { return lower_each_stmt(ctx, &call, env, deferred, indent); }
        if let Some(dirty) = crate::emit::body_model_dirty::try_lower_dirty_stmt(ctx, &call, env, &pad) { return Some(dirty); }
        if let Some(r2) = crate::emit::body_model_r2::try_lower_r2_call(ctx, &call, env).or_else(|| crate::emit::model_r2b::try_lower_r2b_call(ctx, &call, env)) { return Some(if r2.ty == VarType::Unit { format!("{pad}{};\n", r2.code) } else { format!("{pad}let _ = {};\n", r2.code) }); }
        if let Some(expr) = try_lower_rails_call(ctx, &call, env) { return Some(format!("{pad}let _ = {};\n", expr.code)); }
        return None;
    }
    if cname == "later" && call.arguments().is_none() && call.block().is_some() {
        return lower_later_stmt(ctx, &call, env, indent);
    }
    if cname == "raise" && call.block().is_none() {
        return lower_raise_stmt_any(ctx, &call, env, &pad);
    }
    if call.block().is_some() { return None; }
    let (pos, kw) = split_call_args(&call)?;
    match cname {
        "set_cookie" if pos.len() == 2 => return lower_set_cookie_sql(ctx, &pos, &kw, env, indent),
        "set_header" | "response_header" if pos.len() == 2 && kw.is_empty() => {
            let k = lower_string_expr(ctx, &pos[0], env)?;
            let v = lower_string_expr(ctx, &pos[1], env)?;
            ctx.uses_bag = true;
            return Some(format!("{pad}__web_bag.set_header({k}, {v});\n"));
        }
        "delete_cookie" if pos.len() == 1 => {
            let k = prism_util::as_symbol_or_string(&pos[0])?;
            ctx.uses_bag = true;
            return Some(format!("{pad}__web_bag.delete_cookie({});\n", rust_str(&k)));
        }
        "attach" if pos.len() == 3 => return lower_attach_stmt(ctx, &pos, &kw, env, &pad),
        "purge" if pos.len() == 2 => return lower_purge_stmt(ctx, &pos, env, &pad),
        "broadcast" | "broadcast_turbo" | "broadcast_append_to" | "broadcast_prepend_to" | "broadcast_replace_to" | "broadcast_update_to" | "broadcast_remove_to" | "close_remote_connections" => {
            return lower_cable_stmt(ctx, cname, &pos, &kw, env, &pad);
        }
        _ => {}
    }
    if let Some(expr) = try_lower_bare_sql_call(ctx, &call, env)
        .or_else(|| try_lower_inlined_model_method(ctx, &call, env))
        .or_else(|| crate::emit::model_behavior::try_lower_behavior_call(ctx, &call, env))
        .or_else(|| try_lower_rails_call(ctx, &call, env))
    {
        return Some(format!("{pad}let _ = {};\n", expr.code));
    }
    None
}

fn lower_set_cookie_sql(ctx: &mut SqlLowerCtx<'_>, pos: &[ruby_prism::Node<'_>], kw: &BTreeMap<String, ruby_prism::Node<'_>>, env: &BTreeMap<String, VarType>, indent: usize) -> Option<String> {
    let name = prism_util::as_symbol_or_string(&pos[0])?;
    let val = lower_string_expr(ctx, &pos[1], env)?;
    let http_only = kw.get("http_only").and_then(prism_util::as_bool).unwrap_or(true);
    let secure = kw.get("secure").and_then(prism_util::as_bool).unwrap_or(false);
    let encrypted = kw.get("encrypted").and_then(prism_util::as_bool).unwrap_or(false);
    let signed = if encrypted { false } else { kw.get("signed").and_then(prism_util::as_bool).unwrap_or(true) };
    let permanent = kw.get("permanent").and_then(prism_util::as_bool).unwrap_or(false);
    let same_site = kw.get("same_site").and_then(prism_util::as_symbol_or_string).map(|s| match s.to_ascii_lowercase().as_str() { "strict" => "Strict", "none" => "None", _ => "Lax" }).unwrap_or("Lax");
    let ma_code = match kw.get("max_age").and_then(prism_util::as_i64).map(|n| n.max(0) as u64).or_else(|| permanent.then_some(RAILS_PERMANENT_MAX_AGE_SECS)) {
        Some(v) => format!("Some({v})"), None => "None".to_string(),
    };
    ctx.uses_bag = true;
    let pad = " ".repeat(indent);
    let opts = format!("&crate::web_runtime::CookieOptions {{ http_only: {http_only}, same_site: {}, secure: {secure}, max_age: {ma_code}, path: \"/\" }}", rust_str(same_site));
    if let Some(fmt) = kw.get("format").and_then(prism_util::as_symbol_or_string) {
        return Some(format!("{pad}__web_bag.set_cookie_with_format({}, &({val}), {signed}, {encrypted}, {}, {opts});\n", rust_str(&name), rust_str(normalize_cookie_format(&fmt))));
    }
    Some(format!("{pad}__web_bag.set_cookie({}, &({val}), {signed}, {encrypted}, {opts});\n", rust_str(&name)))
}

fn lower_cable_stmt(ctx: &mut SqlLowerCtx<'_>, cname: &str, pos: &[ruby_prism::Node<'_>], kw: &BTreeMap<String, ruby_prism::Node<'_>>, env: &BTreeMap<String, VarType>, pad: &str) -> Option<String> {
    if !ctx.ir.has_cable() { return None; }
    match cname {
        "broadcast" if pos.len() == 2 => {
            let s = lower_string_expr(ctx, &pos[0], env)?;
            let p = lower_json_payload_str(ctx, &pos[1], env)?;
            Some(format!("{pad}crate::cable::broadcast(&({s}), {p});\n"))
        }
        "broadcast" if pos.len() == 1 && !kw.is_empty() => {
            let s = lower_string_expr(ctx, &pos[0], env)?;
            let mut kvs = Vec::new();
            for (k, v) in kw {
                let ve = lower_json_expr(ctx, v, env)?;
                kvs.push(format!("{}: {ve}", rust_str(k)));
            }
            Some(format!("{pad}crate::cable::broadcast(&({s}), serde_json::json!({{ {} }}).to_string());\n", kvs.join(", ")))
        }
        "broadcast_turbo" if !pos.is_empty() => {
            let s = lower_join_stream(ctx, pos, kw, env)?;
            let act = lower_string_expr(ctx, kw.get("action")?, env)?;
            let tgt = lower_string_expr(ctx, kw.get("target")?, env)?;
            let html = kw.get("html").and_then(|n| lower_string_expr(ctx, n, env)).unwrap_or_else(|| "String::new()".to_string());
            let ms = kw.get("maintain_scroll").and_then(prism_util::as_bool).unwrap_or(false);
            Some(format!("{pad}crate::cable::broadcast_turbo(&({s}), &({act}), &({tgt}), &({html}), {ms});\n"))
        }
        "broadcast_append_to" | "broadcast_prepend_to" | "broadcast_replace_to" | "broadcast_update_to" | "broadcast_remove_to" if !pos.is_empty() => {
            let act = cname.trim_start_matches("broadcast_").trim_end_matches("_to");
            let s = lower_join_stream(ctx, pos, kw, env)?;
            let tgt = lower_string_expr(ctx, kw.get("target")?, env)?;
            let html = kw.get("html").and_then(|n| lower_string_expr(ctx, n, env)).unwrap_or_else(|| "String::new()".to_string());
            let ms = kw.get("maintain_scroll").and_then(prism_util::as_bool).unwrap_or(false);
            Some(format!("{pad}crate::cable::broadcast_turbo(&({s}), {}, &({tgt}), &({html}), {ms});\n", rust_str(act)))
        }
        "close_remote_connections" if pos.len() == 1 => {
            let u = lower_string_expr(ctx, &pos[0], env)?;
            let rec = kw.get("reconnect").and_then(prism_util::as_bool).unwrap_or(true);
            Some(format!("{pad}crate::cable::close_remote_connections(&({u}), {rec});\n"))
        }
        _ => None,
    }
}

fn lower_attach_stmt(ctx: &mut SqlLowerCtx<'_>, pos: &[ruby_prism::Node<'_>], kw: &BTreeMap<String, ruby_prism::Node<'_>>, env: &BTreeMap<String, VarType>, pad: &str) -> Option<String> {
    crate::emit::body_sql_rt::lower_attach_sql(ctx, pos, kw, env, pad)
}

fn lower_purge_stmt(ctx: &mut SqlLowerCtx<'_>, pos: &[ruby_prism::Node<'_>], env: &BTreeMap<String, VarType>, pad: &str) -> Option<String> {
    crate::emit::body_sql_rt::lower_purge_sql(ctx, pos, env, pad)
}

fn lower_raise_stmt_any(ctx: &mut SqlLowerCtx<'_>, call: &ruby_prism::CallNode<'_>, env: &BTreeMap<String, VarType>, pad: &str) -> Option<String> {
    if ctx.in_tx { return crate::emit::body_tx::try_lower_raise_stmt(ctx, call, env, pad); }
    if let Some(arg) = call.arguments().and_then(|a| a.arguments().iter().next()) {
        if arg.as_constant_path_node().is_some() || arg.as_constant_read_node().is_some() || arg.as_symbol_node().is_some_and(|s| s.unescaped() == b"not_found") {
            let nf = not_found_response_expr();
            let ret = if with_route_meta(|m| m.in_rescue_unique) { format!("return Ok({nf});") } else { format!("return {nf};") };
            return Some(format!("{pad}{ret}\n"));
        }
        let msg = lower_string_expr(ctx, &arg, env).unwrap_or_else(|| "\"error\".to_string()".to_string());
        let resp = format!("(axum::http::StatusCode::INTERNAL_SERVER_ERROR, {msg}).into_response()");
        let ret = if with_route_meta(|m| m.in_rescue_unique) { format!("return Ok({resp});") } else { format!("return {resp};") };
        return Some(format!("{pad}{ret}\n"));
    }
    Some(format!("{pad}return axum::http::StatusCode::INTERNAL_SERVER_ERROR.into_response();\n"))
}

fn lower_each_stmt<'a>(ctx: &mut SqlLowerCtx<'_>, call: &ruby_prism::CallNode<'a>, env: &BTreeMap<String, VarType>, _deferred: &mut BTreeMap<String, DeferredQuery<'a>>, indent: usize) -> Option<String> {
    let recv = lower_expr(ctx, &call.receiver()?, env)?;
    let item_ty = match &recv.ty {
        VarType::ListRecord(r) => VarType::Record(r.clone()),
        VarType::ListModelRow { model, assoc } => VarType::ModelRow { model: model.clone(), assoc: assoc.clone() },
        VarType::ListPreloadRow { model, fn_name, path } => VarType::PreloadRow { model: model.clone(), fn_name: fn_name.clone(), path: path.clone() },
        VarType::ListScalar(s) => VarType::Scalar(*s),
        _ => return None,
    };
    let block = call.block()?.as_block_node()?;
    let bparams = block.parameters()?.as_block_parameters_node()?.parameters()?;
    let pnode = bparams.requireds().iter().next()?.as_required_parameter_node()?;
    let pname = std::str::from_utf8(pnode.name().as_slice()).ok()?.to_string();
    let pident = safe_local_ident(&pname);
    let stmts: Vec<_> = block.body()?.as_statements_node()?.body().iter().collect();
    let mut inner_env = env.clone();
    inner_env.insert(pname, item_ty);
    let mut inner_def = BTreeMap::new();
    let body = lower_block(ctx, &stmts, &mut inner_env, &mut inner_def, indent + 4, false)?;
    let pad = " ".repeat(indent);
    Some(format!("{pad}for {pident} in &({}) {{\n{body}{pad}}}\n", recv.code))
}

fn lower_later_stmt<'a>(ctx: &mut SqlLowerCtx<'_>, call: &ruby_prism::CallNode<'a>, env: &BTreeMap<String, VarType>, indent: usize) -> Option<String> {
    let block = call.block()?.as_block_node()?;
    let stmts: Vec<_> = block.body()?.as_statements_node()?.body().iter().collect();
    let mut inner_env = env.clone();
    let mut inner_def = BTreeMap::new();
    let prev_rescue = set_in_rescue_unique(false);
    let body = lower_block(ctx, &stmts, &mut inner_env, &mut inner_def, indent + 8, false);
    set_in_rescue_unique(prev_rescue);
    let body = body?;
    let pad = " ".repeat(indent);
    let mut clones = String::new();
    if body.contains("&db") || body.contains("db.") {
        ctx.uses_db = true;
        let _ = writeln!(clones, "{pad}    let db = db.clone();");
    }
    if body.contains("&headers") || body.contains("headers.") {
        ctx.uses_headers = true;
        let _ = writeln!(clones, "{pad}    let headers = headers.clone();");
    }
    if body.contains("&uri") || body.contains("uri.") {
        let _ = writeln!(clones, "{pad}    let uri = uri.clone();");
    }
    for (vname, _) in env {
        if vname.starts_with('@') { continue; }
        let id = safe_local_ident(vname);
        if body.contains(&id) {
            let _ = writeln!(clones, "{pad}    let {id} = {id}.clone();");
        }
    }
    Some(format!("{pad}{{\n{clones}{pad}    tokio::spawn(async move {{\n{pad}        let _ = async move {{\n{body}{pad}            axum::http::StatusCode::OK.into_response()\n{pad}        }}.await;\n{pad}    }});\n{pad}}}\n"))
}

fn lower_begin_rescue<'a>(ctx: &mut SqlLowerCtx<'_>, begin_n: &ruby_prism::BeginNode<'a>, env: &mut BTreeMap<String, VarType>, _deferred: &BTreeMap<String, DeferredQuery<'a>>, indent: usize, expect_response: bool) -> Option<String> {
    let body_stmts: Vec<_> = begin_n.statements()?.body().iter().collect();
    let resc_stmts: Vec<_> = begin_n.rescue_clause()?.statements()?.body().iter().collect();
    let prev = set_in_rescue_unique(true);
    let mut try_env = env.clone();
    let mut try_def = BTreeMap::new();
    let try_code = lower_block(ctx, &body_stmts, &mut try_env, &mut try_def, indent + 8, expect_response);
    set_in_rescue_unique(prev);
    let try_code = try_code?;
    let mut resc_env = env.clone();
    let mut resc_def = BTreeMap::new();
    let resc_code = lower_block(ctx, &resc_stmts, &mut resc_env, &mut resc_def, indent + 8, expect_response)?;
    let pad = " ".repeat(indent);
    if expect_response {
        Some(format!("{pad}match (async {{\n{pad}    let __ok: axum::response::Response = {{\n{try_code}{pad}    }};\n{pad}    Ok::<axum::response::Response, String>(__ok)\n{pad}}}).await {{\n{pad}    Ok(__r) => __r,\n{pad}    Err(__e) if __e.contains(\"UNIQUE\") || __e.contains(\"unique\") => {{\n{resc_code}{pad}    }}\n{pad}    Err(__e) => (axum::http::StatusCode::INTERNAL_SERVER_ERROR, __e).into_response(),\n{pad}}}"))
    } else {
        Some(format!("{pad}if let Err(__e) = (async {{\n{try_code}{pad}    Ok::<(), String>(())\n{pad}}}).await {{ if __e.contains(\"UNIQUE\") || __e.contains(\"unique\") {{\n{resc_code}{pad}}} else {{ return (axum::http::StatusCode::INTERNAL_SERVER_ERROR, __e).into_response(); }} }}\n"))
    }
}

/// Lower CP6b/Rails response statements (`respond_to`, `begin..rescue`, enhanced `redirect_to`, enhanced `render`).
pub(crate) fn lower_rails_response_stmt<'a>(
    ctx: &mut SqlLowerCtx<'_>,
    node: &ruby_prism::Node<'a>,
    env: &mut BTreeMap<String, VarType>,
    deferred: &BTreeMap<String, DeferredQuery<'a>>,
    indent: usize,
) -> Option<String> {
    if let Some(begin_n) = node.as_begin_node() {
        return lower_begin_rescue(ctx, &begin_n, env, deferred, indent, true);
    }
    let call = node.as_call_node()?;
    if call.receiver().is_some() { return None; }
    let cname = std::str::from_utf8(call.name().as_slice()).ok()?;
    if cname == "respond_to" && call.block().is_some() {
        return crate::emit::body_web::body_format::lower_respond_to_sql(ctx, &call, env, deferred, indent);
    }
    if call.block().is_some() { return None; }
    let (pos, kw) = split_call_args(&call)?;
    let pad = " ".repeat(indent);
    if cname == "redirect_to" && pos.len() == 1 {
        return lower_redirect_to_sql(ctx, &pos[0], &kw, env, &pad);
    }
    if cname == "render" {
        if let Some(r) = crate::emit::body_web::body_format::lower_render_sql_ext(ctx, &pos, &kw, env, &pad) { return Some(r); }
    }
    None
}

fn lower_redirect_to_sql(ctx: &mut SqlLowerCtx<'_>, url_node: &ruby_prism::Node<'_>, kw: &BTreeMap<String, ruby_prism::Node<'_>>, env: &BTreeMap<String, VarType>, pad: &str) -> Option<String> {
    let url = lower_string_expr(ctx, url_node, env)?;
    let status = kw.get("status").and_then(parse_status_code).unwrap_or(302);
    let mut pre = String::new();
    for fkey in ["notice", "alert"] {
        if let Some(fnode) = kw.get(fkey) {
            let map = if fkey == "notice" { &ctx.ir.cp5c.notice_map } else { &ctx.ir.cp5c.alert_map };
            let lit = prism_util::as_symbol_or_string(fnode);
            let matched_key = lit.as_deref().and_then(|val| {
                if map.contains_key(val) { Some(val.to_string()) }
                else { map.iter().find(|(_, msg)| msg.as_str() == val).map(|(k, _)| k.clone()) }
            });
            if let Some(key_name) = matched_key {
                ctx.uses_headers = true; ctx.uses_bag = true;
                let _ = write!(pre, "crate::web_runtime::r2r_flash_set_key(&headers, &mut __web_bag, {}); ", rust_str(&key_name));
            } else {
                let val = lower_string_expr(ctx, fnode, env)?;
                ctx.uses_headers = true; ctx.uses_flash = true; ctx.uses_bag = true;
                let _ = write!(pre, "__flash.set_next({}, {val}); ", rust_str(fkey));
            }
        }
    }
    ctx.uses_headers = true;
    let core = format!("{{ let __raw_loc = {url}; let __loc = if __raw_loc.starts_with('/') {{ if let Some(__h) = headers.get(\"host\").and_then(|v| v.to_str().ok()).filter(|h| !h.is_empty()) {{ let __p = headers.get(\"x-forwarded-proto\").and_then(|v| v.to_str().ok()).filter(|s| !s.is_empty()).unwrap_or(\"http\"); format!(\"{{__p}}://{{__h}}{{__raw_loc}}\") }} else {{ __raw_loc }} }} else {{ __raw_loc }}; (axum::http::StatusCode::from_u16({status}).unwrap_or(axum::http::StatusCode::FOUND), [(axum::http::header::LOCATION, __loc)], [(axum::http::header::CONTENT_TYPE, \"text/html; charset=utf-8\")], ()).into_response() }}");
    let body = if pre.is_empty() { core } else { format!("{{ {pre}{core} }}") };
    Some(format!("{pad}{body}"))
}

pub(crate) fn push_local_slice(ctx: &SqlLowerCtx<'_>, k: &str, expr: &Expr, pre: &mut Vec<String>, entries: &mut Vec<(String, String)>) -> bool {
    match &expr.ty {
        VarType::Scalar(ScalarType::Bool) => entries.push((k.to_string(), format!("if {} {{ \"true\" }} else {{ \"false\" }}", strip_outer_parens(&expr.code)))),
        VarType::Scalar(ScalarType::String) if expr.is_str_lit => entries.push((k.to_string(), expr.code.clone())),
        VarType::Scalar(ScalarType::String) => { let lv = format!("__lv_{}", pre.len()); pre.push(format!("let {lv} = &({});", expr.code)); entries.push((k.to_string(), format!("AsRef::<str>::as_ref({lv})"))); }
        VarType::OptScalar(ScalarType::String) => { let lv = format!("__lv_{}", pre.len()); pre.push(format!("let {lv} = &({});", expr.code)); entries.push((k.to_string(), format!("{lv}.as_deref().unwrap_or(\"\")"))); }
        VarType::Scalar(ScalarType::I64) => body_http::push_itoa_slice_entry(k.to_string(), &expr.code, false, false, pre, entries),
        VarType::Scalar(ScalarType::I32) => body_http::push_itoa_slice_entry(k.to_string(), &expr.code, false, true, pre, entries),
        VarType::OptScalar(ScalarType::I64) => body_http::push_itoa_slice_entry(k.to_string(), &expr.code, true, false, pre, entries),
        VarType::OptScalar(ScalarType::I32) => body_http::push_itoa_slice_entry(k.to_string(), &expr.code, true, true, pre, entries),
        VarType::OptScalar(ScalarType::Bool) => entries.push((k.to_string(), format!("match {} {{ Some(true) => \"true\", Some(false) => \"false\", None => \"\" }}", strip_outer_parens(&expr.code)))),
        VarType::Scalar(ScalarType::F64) | VarType::U64 => { let lv = format!("__lv_{}", pre.len()); pre.push(format!("let {lv} = ({}).to_string();", expr.code)); entries.push((k.to_string(), format!("{lv}.as_str()"))); }
        VarType::OptScalar(ScalarType::F64) => { let lv = format!("__lv_{}", pre.len()); pre.push(format!("let {lv} = ({}).map(|v| v.to_string());", expr.code)); entries.push((k.to_string(), format!("{lv}.as_deref().unwrap_or(\"\")"))); }
        VarType::Nil => entries.push((k.to_string(), "\"\"".to_string())),
        VarType::ValidationErrors => crate::emit::view_bridge::push_validation_errors_entries(k, &expr.code, pre, entries),
        VarType::ModelRow { model, .. } => return crate::emit::view_bridge::push_model_row_dotted_slice_entries(ctx, k, &expr.code, model, false, pre, entries),
        VarType::TrackedModelRow { model } => return crate::emit::view_bridge::push_model_row_dotted_slice_entries(ctx, k, &expr.code, model, true, pre, entries),
        VarType::Flash => {
            let v = format!("__fl_{}", pre.len());
            pre.push(format!("let {v} = &({});", expr.code));
            entries.push((format!("{k}.on"), format!("if {v}.on {{ \"1\" }} else {{ \"\" }}")));
            entries.push((format!("{k}.alert"), format!("if {v}.alert {{ \"1\" }} else {{ \"\" }}")));
            entries.push((format!("{k}.key"), format!("{v}.key.as_str()")));
            entries.push((format!("{k}.text"), format!("{v}.text.as_str()")));
        }
        VarType::Record(rec_name) => { let Some(rec) = ctx.ir.sql.records.iter().find(|r| r.name == *rec_name) else { return false; }; body_http::push_record_dotted_slice_entries(k, &expr.code, rec, pre, entries); }
        VarType::ListRecord(_) | VarType::ListModelRow { .. } | VarType::ListScalar(_) => {
            let idx = pre.len();
            pre.push(format!("let __lst_{idx} = &({});", expr.code));
            pre.push(format!("let __lv_{idx} = if __lst_{idx}.is_empty() {{ None }} else {{ Some(serde_json::to_string(__lst_{idx}).unwrap_or_default()) }};"));
            entries.push((k.to_string(), format!("__lv_{idx}.as_deref().unwrap_or(\"\")")));
        }
        _ => return false,
    }
    true
}

/// Lower single- or multi-statement `if ... else ... end` in value position.
pub(crate) fn try_lower_if_value_expr(ctx: &mut SqlLowerCtx<'_>, if_node: &ruby_prism::IfNode<'_>, env: &BTreeMap<String, VarType>) -> Option<Expr> {
    let cond = lower_cond_expr(ctx, &if_node.predicate(), env)?;
    let then_stmts: Vec<_> = if_node.statements()?.body().iter().collect();
    let (te_code, te_ty) = lower_branch_value(ctx, &then_stmts, env, &if_node.predicate(), true)?;
    let sub = if_node.subsequent()?;
    let (ee_code, ee_ty) = if let Some(elsif_n) = sub.as_if_node() {
        let e = try_lower_if_value_expr(ctx, &elsif_n, env)?;
        (e.code, e.ty)
    } else {
        let else_stmts: Vec<_> = sub.as_else_node()?.statements()?.body().iter().collect();
        lower_branch_value(ctx, &else_stmts, env, &if_node.predicate(), false)?
    };
    let (tc, ec, ty) = if te_ty == VarType::Nil && ee_ty != VarType::Nil {
        let opt_ty = wrap_ty_opt(&ee_ty)?;
        ("None".to_string(), wrap_val_opt(&ee_code, &ee_ty), opt_ty)
    } else if ee_ty == VarType::Nil && te_ty != VarType::Nil {
        let opt_ty = wrap_ty_opt(&te_ty)?;
        (wrap_val_opt(&te_code, &te_ty), "None".to_string(), opt_ty)
    } else if te_ty == VarType::Scalar(ScalarType::String) || ee_ty == VarType::Scalar(ScalarType::String) {
        (coerce_to_scalar(&Expr { code: te_code, ty: te_ty, is_str_lit: false }, ScalarType::String),
         coerce_to_scalar(&Expr { code: ee_code, ty: ee_ty, is_str_lit: false }, ScalarType::String),
         VarType::Scalar(ScalarType::String))
    } else if te_ty == ee_ty {
        (te_code, ee_code, te_ty)
    } else { return None; };
    Some(Expr { code: format!("(if {} {{ {tc} }} else {{ {ec} }})", strip_outer_parens(&cond.code)), ty, is_str_lit: false })
}

fn wrap_ty_opt(ty: &VarType) -> Option<VarType> {
    match ty { VarType::Scalar(s) => Some(VarType::OptScalar(*s)), VarType::Record(r) => Some(VarType::OptRecord(r.clone())), VarType::OptScalar(_) | VarType::OptRecord(_) | VarType::OptModelRow { .. } => Some(ty.clone()), _ => None }
}
fn wrap_val_opt(code: &str, ty: &VarType) -> String {
    match ty { VarType::OptScalar(_) | VarType::OptRecord(_) | VarType::OptModelRow { .. } => format!("({code}).clone()"), _ => format!("Some(({code}).clone())") }
}

fn lower_branch_value(ctx: &mut SqlLowerCtx<'_>, stmts: &[ruby_prism::Node<'_>], env: &BTreeMap<String, VarType>, pred: &ruby_prism::Node<'_>, is_then: bool) -> Option<(String, VarType)> {
    if stmts.is_empty() { return None; }
    let mut local_env = env.clone();
    let mut pre = String::new();
    // Narrow nil check if `if x.nil?` -> else branch has unwrapped `x`
    if let Some((vname, neg)) = extract_nil_check(pred) {
        if neg == is_then {
            if let Some(inner) = local_env.get(&vname).and_then(VarType::unwrap_optional) {
                let ident = safe_local_ident(&vname);
                let _ = write!(pre, "let {ident} = {ident}.clone().unwrap(); ");
                local_env.insert(vname, inner);
            }
        }
    }
    for s in &stmts[..stmts.len() - 1] {
        let w = s.as_local_variable_write_node()?;
        let vn = std::str::from_utf8(w.name().as_slice()).ok()?.to_string();
        let e = lower_expr(ctx, &w.value(), &local_env)?;
        let id = safe_local_ident(&vn);
        let _ = write!(pre, "let {id} = {}; ", strip_outer_parens(&e.code));
        local_env.insert(vn, e.ty);
    }
    let tail_node = stmts.last()?;
    let tail = lower_expr(ctx, tail_node, &local_env)?;
    let tail_code = if tail_node.as_local_variable_read_node().is_some() && !matches!(tail.ty, VarType::Scalar(ScalarType::I64 | ScalarType::I32 | ScalarType::F64 | ScalarType::Bool) | VarType::U64 | VarType::Unit | VarType::Nil) {
        format!("({}).clone()", tail.code)
    } else { tail.code };
    let code = if pre.is_empty() { tail_code } else { format!("{{ {pre}{tail_code} }}") };
    Some((code, tail.ty))
}

/// Extended `params[:field]` lookup supporting uploads, lists, defaults, and `merge_query_params`.
pub(crate) fn try_lower_params_read_ext(ctx: &mut SqlLowerCtx<'_>, field: &str) -> Option<Expr> {
    let ps = ctx.pspec?;
    let f = ps.fields.iter().find(|f| f.name == field)?;
    let chk = params_has_checks(ps);
    if f.source == ParamSource::Form && (f.is_upload || f.list || (!chk && (ctx.ir.cp5c.merge_query_params || ps.fields.iter().any(|x| x.is_upload || x.list)))) {
        ctx.uses_headers = true;
        let ty = if f.is_upload { VarType::Upload } else if f.list { VarType::ListScalar(f.ty) } else if f.optional { VarType::OptScalar(f.ty) } else { VarType::Scalar(f.ty) };
        return Some(Expr { code: format!("__pf_{field}"), ty, is_str_lit: false });
    }
    if f.source == ParamSource::Query && !chk && f.default.is_some() {
        let ty = if f.optional { VarType::OptScalar(f.ty) } else { VarType::Scalar(f.ty) };
        return Some(Expr { code: format!("__pq_{field}"), ty, is_str_lit: false });
    }
    None
}

pub(crate) use crate::emit::body_sql_ext::{try_lower_inlined_model_method, try_lower_rails_tx_expr};
