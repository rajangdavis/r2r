//! Shared `respond_to` negotiation and `render` (`html`/`json`/`xml`/`plain`/`turbo_stream`) lowering.

use crate::emit::body::{parse_status_code, rust_str, safe_local_ident};
use crate::emit::body_http;
use crate::emit::body_sql::DeferredQuery;
use crate::emit::body_sql_expr::{lower_expr, lower_json_expr, Expr, SqlLowerCtx, VarType};
use crate::emit::body_sql_stmts::{lower_status_u16, push_local_slice};
use crate::emit::body_sql_web::lower_string_expr as lower_sql_str;
use crate::emit::body_web::{lower_block as lower_web_block, lower_json_expr as lower_web_json, lower_string_expr as lower_web_str, WebCtx};
use crate::emit::body_web_rails;
use r2r_core::prism_util;
use r2r_tower::axum_layers_has_csrf;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

/// Lower `render xml: expr[, status: ..., content_type: ...]` into an Axum `Response` expression.
pub(crate) fn lower_xml_render(status_expr: &str, body_expr: String, ct_expr: Option<String>) -> String {
    let ct = ct_expr.unwrap_or_else(|| "\"application/xml; charset=utf-8\"".to_string());
    format!(
        "(axum::http::StatusCode::from_u16({status_expr}).unwrap_or(axum::http::StatusCode::OK), [(axum::http::header::CONTENT_TYPE, {ct})], {body_expr}).into_response()"
    )
}

/// Shared `respond_to` block lowering supporting `html`, `json`, `xml`, `turbo_stream`, and `text`/`txt`/`plain`.
pub(crate) fn lower_respond_to_with<'a>(
    call: &ruby_prism::CallNode<'a>,
    indent: usize,
    mut lower_arm: impl FnMut(&[ruby_prism::Node<'a>], usize) -> Option<String>,
) -> Option<String> {
    let stmts = call.block()?.as_block_node()?.body()?.as_statements_node()?;
    let mut arms: BTreeMap<&'static str, String> = BTreeMap::new();
    for stmt in stmts.body().iter() {
        let fc = stmt.as_call_node()?;
        let fk = match std::str::from_utf8(fc.name().as_slice()).ok()? {
            "turbo_stream" => "turbo_stream",
            "html" => "html",
            "json" => "json",
            "xml" => "xml",
            "text" | "txt" | "plain" => "text",
            _ => return None,
        };
        let fstmts: Vec<_> = fc.block()?.as_block_node()?.body()?.as_statements_node()?.body().iter().collect();
        arms.insert(fk, lower_arm(&fstmts, indent + 8)?);
    }
    let (pad, arm_pad) = (" ".repeat(indent), " ".repeat(indent + 4));
    let mut out = format!("{pad}match __req_format {{\n");
    for k in ["turbo_stream", "json", "xml", "text"] {
        if let Some(c) = arms.get(k) {
            let _ = writeln!(out, "{arm_pad}\"{k}\" => {{\n{c}{arm_pad}}}");
        }
    }
    if let Some(c) = arms.get("html") {
        let _ = writeln!(out, "{arm_pad}_ => {{\n{c}{arm_pad}}}");
    } else {
        let _ = writeln!(out, "{arm_pad}_ => axum::http::StatusCode::NOT_ACCEPTABLE.into_response(),");
    }
    let _ = write!(out, "{pad}}}");
    Some(out)
}

/// Lower `respond_to` in `body_web`.
pub(crate) fn lower_respond_to_web(ctx: &mut WebCtx<'_>, call: &ruby_prism::CallNode<'_>, indent: usize) -> Option<String> {
    ctx.f.uri = true;
    ctx.f.headers = true;
    ctx.f.format = true;
    lower_respond_to_with(call, indent, |fstmts, ind| lower_web_block(ctx, fstmts, ind, true))
}

/// Lower `render` (including `plain:`, `json:`, `xml:`, `turbo_stream:`, and view/partial) in `body_web`.
pub(crate) fn lower_render_web(ctx: &mut WebCtx<'_>, pos: &[ruby_prism::Node<'_>], kw: &BTreeMap<String, ruby_prism::Node<'_>>) -> Option<String> {
    let status = kw.get("status").and_then(parse_status_code).unwrap_or(200);
    if let Some(plain_n) = kw.get("plain") {
        let body = lower_web_str(ctx, plain_n)?;
        return Some(format!("(axum::http::StatusCode::from_u16({status}).unwrap_or(axum::http::StatusCode::OK), [(axum::http::header::CONTENT_TYPE, \"text/plain; charset=utf-8\")], {body}).into_response()"));
    }
    if let Some(xml_n) = kw.get("xml") {
        let body = lower_web_str(ctx, xml_n)?;
        let ct = match kw.get("content_type") { Some(c) => Some(lower_web_str(ctx, c)?), None => None };
        return Some(lower_xml_render(&format!("{status}_u16"), body, ct));
    }
    if let Some(json_n) = kw.get("json") {
        let jexpr = lower_web_json(ctx, json_n)?;
        if let Some(ct_n) = kw.get("content_type") {
            let ct = lower_web_str(ctx, ct_n)?;
            return Some(format!("(axum::http::StatusCode::from_u16({status}).unwrap_or(axum::http::StatusCode::OK), [(axum::http::header::CONTENT_TYPE, {ct})], serde_json::to_string(&({jexpr})).unwrap_or_default()).into_response()"));
        }
        return Some(format!("(axum::http::StatusCode::from_u16({status}).unwrap_or(axum::http::StatusCode::OK), axum::Json({jexpr})).into_response()"));
    }
    if let Some(ts_n) = kw.get("turbo_stream") {
        return Some(body_http::lower_turbo_stream_render(status, &lower_web_str(ctx, ts_n)?));
    }
    let is_partial = kw.contains_key("partial");
    let view_node = kw.get("partial").or_else(|| kw.get("html")).or_else(|| pos.first())?;
    if !ctx.ir.has_views() { return None; }
    let view_name = prism_util::as_symbol_or_string(view_node)?;
    let layout_opt = if is_partial { "None".to_string() } else { body_web_rails::lower_render_layout_opt(ctx, kw)? };
    let mut inserts = Vec::new();
    if let Some(lnode) = kw.get("locals") {
        let elems: Vec<_> = if let Some(h) = lnode.as_hash_node() { h.elements().iter().collect() } else if let Some(kh) = lnode.as_keyword_hash_node() { kh.elements().iter().collect() } else { return None; };
        for e in elems {
            let a = e.as_assoc_node()?;
            inserts.push(format!("locals.insert({}, {});", rust_str(&prism_util::as_symbol_or_string(&a.key())?), lower_web_str(ctx, &a.value())?));
        }
    }
    if ctx.ir.html.has_locales() {
        ctx.f.uri = true; ctx.f.headers = true; ctx.f.locale = true;
        inserts.push("locals.insert(\"__locale\", __req_locale.as_str().to_string());".to_string());
    }
    if ctx.ir.html.uses_csrf_token() && axum_layers_has_csrf(&ctx.ir.layers) {
        ctx.f.csrf = true;
        inserts.push("if let Some(axum::Extension(ref tok)) = csrf_ext { locals.insert(\"__csrf_token\", tok.0.clone()); }".to_string());
    }
    let mut_kw = if inserts.is_empty() { "" } else { "mut " };
    let ident = r2r_html::sanitize_ident(&view_name);
    let call_html = match (is_partial, ctx.ir.html.find_partial(&view_name).is_some(), ctx.ir.html.find_view(&view_name).is_some()) {
        (true, true, _) => format!("crate::views::render_partial_map_{ident}(&locals)"),
        (true, false, _) => format!("crate::views::render_partial({}, &locals).unwrap_or_default()", rust_str(&view_name)),
        (false, _, true) => format!("crate::views::render_view_{ident}({layout_opt}, &locals)"),
        (false, _, false) => format!("crate::views::render_view({}, {layout_opt}, &locals).unwrap_or_default()", rust_str(&view_name)),
    };
    let resp_tail = match kw.get("content_type") {
        Some(ct_n) => format!("(axum::http::StatusCode::from_u16({status}).unwrap_or(axum::http::StatusCode::OK), [(axum::http::header::CONTENT_TYPE, {})], html).into_response()", lower_web_str(ctx, ct_n)?),
        None => format!("(axum::http::StatusCode::from_u16({status}).unwrap_or(axum::http::StatusCode::OK), axum::response::Html(html)).into_response()"),
    };
    Some(format!("{{ let {mut_kw}locals: std::collections::BTreeMap<&str, String> = std::collections::BTreeMap::new(); {} let html = {call_html}; {resp_tail} }}", inserts.join(" ")))
}

/// Lower `respond_to` in SQL/unified route handlers.
pub(crate) fn lower_respond_to_sql<'a>(
    ctx: &mut SqlLowerCtx<'_>,
    call: &ruby_prism::CallNode<'a>,
    env: &BTreeMap<String, VarType>,
    _deferred: &BTreeMap<String, DeferredQuery<'a>>,
    indent: usize,
) -> Option<String> {
    ctx.uses_headers = true;
    lower_respond_to_with(call, indent, |fstmts, ind| {
        let mut arm_env = env.clone();
        let mut arm_def = BTreeMap::new();
        crate::emit::body_sql::lower_block(ctx, fstmts, &mut arm_env, &mut arm_def, ind, true)
    })
}

/// Lower extended `render` (`plain:`, `xml:`, `json:`, `from:`, `partial:`, views) in SQL/unified handlers.
pub(crate) fn lower_render_sql_ext(
    ctx: &mut SqlLowerCtx<'_>,
    pos: &[ruby_prism::Node<'_>],
    kw: &BTreeMap<String, ruby_prism::Node<'_>>,
    env: &BTreeMap<String, VarType>,
    pad: &str,
) -> Option<String> {
    let status_expr = match kw.get("status") { Some(n) => lower_status_u16(ctx, n, env)?, None => "200_u16".to_string() };
    if let Some(pnode) = kw.get("plain") {
        let body = lower_sql_str(ctx, pnode, env)?;
        let resp = format!("(axum::http::StatusCode::from_u16({status_expr}).unwrap_or(axum::http::StatusCode::OK), [(axum::http::header::CONTENT_TYPE, \"text/plain; charset=utf-8\")], {body}).into_response()");
        let wrapped = match kw.get("headers") { Some(h) => body_http::lower_response_headers_wrap(&resp, h, &mut |n| lower_sql_str(ctx, n, env))?, None => resp };
        return Some(format!("{pad}{wrapped}"));
    }
    if let Some(xnode) = kw.get("xml") {
        let body = lower_sql_str(ctx, xnode, env)?;
        let ct = match kw.get("content_type") { Some(c) => Some(lower_sql_str(ctx, c, env)?), None => None };
        let resp = lower_xml_render(&status_expr, body, ct);
        let wrapped = match kw.get("headers") { Some(h) => body_http::lower_response_headers_wrap(&resp, h, &mut |n| lower_sql_str(ctx, n, env))?, None => resp };
        return Some(format!("{pad}{wrapped}"));
    }
    if let Some(jnode) = kw.get("json") {
        if let Some(resp) = crate::emit::model_validation::try_lower_validation_json_render(ctx, jnode, &status_expr, kw.get("content_type"), kw.get("headers"), env) {
            return Some(format!("{pad}{resp}"));
        }
        if !kw.contains_key("content_type") && !kw.contains_key("headers") && kw.get("status").and_then(parse_status_code).is_some() { return None; }
        let payload = lower_json_expr(ctx, jnode, env)?;
        let resp = if let Some(ct_n) = kw.get("content_type") {
            let ct = lower_sql_str(ctx, ct_n, env)?;
            format!("(axum::http::StatusCode::from_u16({status_expr}).unwrap_or(axum::http::StatusCode::OK), [(axum::http::header::CONTENT_TYPE, {ct})], serde_json::to_string(&({payload})).unwrap_or_default()).into_response()")
        } else {
            format!("(axum::http::StatusCode::from_u16({status_expr}).unwrap_or(axum::http::StatusCode::OK), axum::Json({payload})).into_response()")
        };
        let wrapped = match kw.get("headers") { Some(h) => body_http::lower_response_headers_wrap(&resp, h, &mut |n| lower_sql_str(ctx, n, env))?, None => resp };
        return Some(format!("{pad}{wrapped}"));
    }
    if !ctx.ir.has_views() { return None; }
    let is_partial = kw.contains_key("partial");
    let view_node = kw.get("partial").or_else(|| kw.get("html")).or_else(|| pos.first())?;
    let view_name = prism_util::as_symbol_or_string(view_node)?;
    let frame_opt_out = kw.get("frame_layout").and_then(prism_util::as_bool) == Some(false);
    let layout_opt = if is_partial {
        "None".to_string()
    } else {
        match kw.get("layout") {
            None => match ctx.ir.turbo_frame_layout.as_deref() {
                Some(fl) if !frame_opt_out => {
                    ctx.uses_headers = true;
                    format!("if headers.contains_key(\"turbo-frame\") {{ Some({}) }} else {{ None }}", rust_str(fl))
                }
                _ => "None".to_string(),
            },
            Some(n) if prism_util::as_bool(n) == Some(false) => "Some(\"\")".to_string(),
            Some(n) => format!("Some({})", rust_str(&prism_util::as_symbol_or_string(n)?)),
        }
    };
    let needed_vars = if is_partial {
        ctx.ir.html.view_referenced_vars(&view_name, Some(""), None)
    } else {
        let lo = match kw.get("layout") {
            Some(n) if prism_util::as_bool(n) == Some(false) => Some(""),
            Some(n) => prism_util::as_symbol_or_string(n).map(|_| ""),
            None => None,
        };
        let lo_str = kw.get("layout").and_then(prism_util::as_symbol_or_string);
        let lo_ref = match (kw.get("layout").and_then(prism_util::as_bool), lo_str.as_deref()) {
            (Some(false), _) => Some(""),
            (_, Some(s)) => Some(s),
            _ => lo,
        };
        let tfl = if frame_opt_out { None } else { ctx.ir.turbo_frame_layout.as_deref() };
        ctx.ir.html.view_referenced_vars(&view_name, lo_ref, tfl)
    };
    let mut explicit_keys = BTreeSet::new();
    let mut explicit_pairs = Vec::new();
    if let Some(lnode) = kw.get("locals") {
        let elems: Vec<_> = if let Some(h) = lnode.as_hash_node() { h.elements().iter().collect() }
        else if let Some(kh) = lnode.as_keyword_hash_node() { kh.elements().iter().collect() } else { return None; };
        for e in elems {
            let a = e.as_assoc_node()?;
            let k = prism_util::as_symbol_or_string(&a.key())?;
            explicit_keys.insert(k.clone());
            explicit_pairs.push((k, a.value()));
        }
    }
    let mut pre = Vec::new();
    let mut entries = Vec::new();
    let from_val = match kw.get("from") {
        Some(fnode) => {
            let e = lower_expr(ctx, fnode, env)?;
            let rec_spec = match &e.ty { VarType::Record(rn) => ctx.ir.sql.records.iter().find(|r| r.name == *rn), _ => None };
            if let Some(rec) = rec_spec {
                let pre_len = pre.len();
                let ent_len = entries.len();
                pre.push(format!("let __from_rec = &({});", e.code));
                if body_http::push_record_slice_entries("__from_rec", rec, &explicit_keys, needed_vars.as_ref(), &mut pre, &mut entries) {
                    None
                } else {
                    pre.truncate(pre_len);
                    entries.truncate(ent_len);
                    Some(format!("serde_json::to_value(&({})).unwrap_or(serde_json::Value::Null)", e.code))
                }
            } else {
                Some(format!("serde_json::to_value(&({})).unwrap_or(serde_json::Value::Null)", e.code))
            }
        }
        None => None,
    };
    for (vname, vty) in env {
        if vname.starts_with('@') || explicit_keys.contains(vname) || needed_vars.as_ref().is_some_and(|nv| !nv.contains(vname)) || matches!(vty, VarType::Record(_) | VarType::OptRecord(_) | VarType::ModelRow { .. } | VarType::OptModelRow { .. }) { continue; }
        let e = Expr { code: safe_local_ident(vname), ty: vty.clone(), is_str_lit: false };
        let _ = push_local_slice(ctx, vname, &e, &mut pre, &mut entries);
    }
    for (vname, vty) in env {
        let Some(bare) = vname.strip_prefix('@') else { continue; };
        if explicit_keys.contains(bare) { continue; }
        let e = Expr { code: format!("__ivar_{}", safe_local_ident(bare)), ty: vty.clone(), is_str_lit: false };
        let _ = push_local_slice(ctx, bare, &e, &mut pre, &mut entries);
    }
    for (k, vnode) in explicit_pairs {
        let e = lower_expr(ctx, &vnode, env)?;
        if !push_local_slice(ctx, &k, &e, &mut pre, &mut entries) { return None; }
    }
    crate::emit::view_bridge::push_sql_view_system_locals(ctx, &explicit_keys, &mut pre, &mut entries);
    let ident = r2r_html::sanitize_ident(&view_name);
    let call_html = match (is_partial, ctx.ir.html.find_partial(&view_name).is_some(), ctx.ir.html.find_view(&view_name).is_some()) {
        (true, true, _) => format!("crate::views::render_partial_map_{ident}(&locals)"),
        (true, false, _) => format!("crate::views::render_partial({}, &locals).unwrap_or_default()", rust_str(&view_name)),
        (false, _, true) => format!("crate::views::render_view_{ident}({layout_opt}, &locals)"),
        (false, true, false) => format!("crate::views::render_partial_map_{ident}(&locals)"),
        (false, false, false) => format!("crate::views::render_view({}, {layout_opt}, &locals).unwrap_or_default()", rust_str(&view_name)),
    };
    let resp_tail = match kw.get("content_type") {
        Some(ct_n) => format!("let html = {call_html}; (axum::http::StatusCode::from_u16({status_expr}).unwrap_or(axum::http::StatusCode::OK), [(axum::http::header::CONTENT_TYPE, {})], html).into_response()", lower_sql_str(ctx, ct_n, env)?),
        None => format!("let html = {call_html}; (axum::http::StatusCode::from_u16({status_expr}).unwrap_or(axum::http::StatusCode::OK), axum::response::Html(html)).into_response()"),
    };
    let full = if let Some(fv) = from_val.as_deref() {
        let mut inserts = Vec::with_capacity(entries.len());
        for (k, v) in &entries { inserts.push(format!("locals.insert({}, ({v}).to_string());", rust_str(k))); }
        let core = body_http::build_locals_block(Some(fv), &inserts, &resp_tail);
        if pre.is_empty() { core } else { format!("{{ {} {core} }}", pre.join(" ")) }
    } else {
        body_http::build_slice_locals_block(&pre, &entries, &resp_tail)
    };
    let wrapped = match kw.get("headers") { Some(h) => body_http::lower_response_headers_wrap(&full, h, &mut |n| lower_sql_str(ctx, n, env))?, None => full };
    Some(format!("{pad}{wrapped}"))
}

fn lower_web_segment(ctx: &mut WebCtx<'_>, seg_src: &str, indent: usize, tail_resp: bool) -> Option<String> {
    if seg_src.trim().is_empty() { return Some(String::new()); }
    let wrapped = format!("__r2r_route do\n{seg_src}\nend");
    let parsed = ruby_prism::parse(wrapped.as_bytes());
    if parsed.errors().next().is_some() { return None; }
    let call = parsed.node().as_program_node()?.statements().body().iter().next()?.as_call_node()?;
    let Some(body) = call.block()?.as_block_node()?.body() else { return Some(String::new()); };
    let stmts: Vec<ruby_prism::Node<'_>> = body.as_statements_node()?.body().iter().collect();
    if stmts.is_empty() { return Some(String::new()); }
    lower_web_block(ctx, &stmts, indent, tail_resp)
}

pub(crate) fn lower_web_filter_chain(ctx: &mut WebCtx<'_>, chain: &crate::ir::RouteFilterChain) -> Option<String> {
    ctx.f.bag = true;
    ctx.f.in_chain = true;
    let mut inner = String::new();
    inner.push_str(&lower_web_segment(ctx, &chain.before_source, 8, false)?);
    for af in &chain.around_filters {
        inner.push_str(&lower_web_segment(ctx, &af.pre_source, 8, false)?);
    }
    let saved_vars = ctx.vars.clone();
    let action_code = if chain.action_source.trim().is_empty() {
        "            axum::http::StatusCode::NO_CONTENT.into_response()\n".to_string()
    } else {
        lower_web_segment(ctx, &chain.action_source, 12, true)?
    };
    ctx.vars = saved_vars;
    let _ = writeln!(inner, "        let __action_res: axum::response::Response = (async {{\n{action_code}        }}).await;");
    for af in chain.around_filters.iter().rev() {
        inner.push_str(&lower_web_segment(ctx, &af.post_source, 8, false)?);
    }
    for after in &chain.after_sources {
        inner.push_str(&lower_web_segment(ctx, after, 8, false)?);
    }
    inner.push_str("        __action_res\n");
    let mut out = format!("    let __res: axum::response::Response = (async {{\n{inner}    }}).await;\n");
    if ctx.f.mut_session { out.push_str("    __session.commit(&mut __web_bag);\n"); }
    if ctx.f.flash { out.push_str("    __flash.commit(&mut __web_bag);\n"); }
    out.push_str("    __web_bag.apply(__res)\n");
    Some(out)
}

