use crate::emit::body::{embedded_file_const, parse_status_code, rust_str, safe_local_ident, split_call_args};
use crate::emit::body_http;
use crate::emit::body_web_rails;
use crate::ir::{AxumIr, HttpMethod, RouteSpec};
use r2r_core::prism_util;
use r2r_tower::axum_layers_has_csrf;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum WType { Str, OptStr, Upload, TraxUpload, Int, OptInt, Bool, Map }

#[derive(Default)]
pub(crate) struct WebFlags {
    pub(crate) headers: bool, pub(crate) uri: bool, pub(crate) csrf: bool, pub(crate) bag: bool,
    pub(crate) session: bool, pub(crate) mut_session: bool, pub(crate) flash: bool, pub(crate) format: bool,
    pub(crate) multipart: bool, pub(crate) form: bool, pub(crate) raw_body: bool, pub(crate) locale: bool,
}

pub(crate) struct WebCtx<'a> {
    pub(crate) ir: &'a AxumIr,
    pub(crate) route: &'a RouteSpec,
    path_params: Vec<String>,
    used_path_params: BTreeSet<String>,
    pub(crate) f: WebFlags,
    vars: BTreeMap<String, WType>,
}

/// Returns `true` when this route should be lowered through the full-stack web lowerer.
pub fn should_use_web_lowerer(ir: &AxumIr, route: &RouteSpec) -> bool {
    let b = &route.body_source;
    if b.trim().is_empty() { return false; }
    if crate::ir::body_uses_web_runtime(b) || b.contains("head(") || b.contains("head :") || b.contains("return ") || b.contains("unless ") || b.contains("if ") || b.contains("render json:") || b.contains("legacy_session") || b.contains("current_principal") || b.contains("credentials.") || b.contains("password_hash") || b.contains("password_verify")
        || b.contains("send_file(") || b.contains("send_data(") || b.contains("render_to_string(") || b.contains("turbo_stream") || b.contains("turbo_frame_request?") || b.contains("crc32(") || b.contains("qr_code_svg(") || b.contains("urlsafe_decode64(") || b.contains("request_ip") || b.contains("user_agent") || b.contains("request_base_url") || b.contains("headers:") || b.contains("partial:") || b.contains(".replace(") || b.contains(".gsub(") || b.contains("action_text_html(") || b.contains("plain_text(") || b.contains("sanitize_html(") || body_web_rails::body_uses_rails_or_cable(b) {
        return true;
    }
    let renders_view = route.renders_view.is_some() || b.contains("render :") || b.contains("render(:");
    if renders_view && (ir.html.has_locales() || ir.turbo_frame_layout.is_some() || (ir.html.uses_csrf_token() && axum_layers_has_csrf(&ir.layers))) {
        return true;
    }
    ir.format_extensions && !route.path_params().is_empty()
}

/// Attempt to emit a complete Axum handler function for a full-stack web route.
pub fn try_emit_handler(ir: &AxumIr, hname: &str, route: &RouteSpec) -> Option<String> {
    if route.body_source.trim().is_empty() { return None; }
    let wrapped = format!("__r2r_route {}", route.body_source);
    let parsed = ruby_prism::parse(wrapped.as_bytes());
    if parsed.errors().next().is_some() { return None; }
    let call = parsed.node().as_program_node()?.statements().body().iter().next()?.as_call_node()?;
    let stmts: Vec<ruby_prism::Node<'_>> = call.block()?.as_block_node()?.body()?.as_statements_node()?.body().iter().collect();
    if stmts.is_empty() { return None; }

    let mut ctx = WebCtx {
        ir, route, path_params: crate::emit::routes::extract_route_path_params(&route.path), used_path_params: BTreeSet::new(),
        f: WebFlags::default(), vars: BTreeMap::new(),
    };
    let body_code = lower_block(&mut ctx, &stmts, 4, true)?;

    let mut sig_args = Vec::new();
    if !ctx.path_params.is_empty() && !ctx.used_path_params.is_empty() {
        if ctx.path_params.len() == 1 {
            sig_args.push(format!("axum::extract::Path(path_{}): axum::extract::Path<String>", ctx.path_params[0]));
        } else {
            let names: Vec<String> = ctx.path_params.iter().map(|p| if ctx.used_path_params.contains(p) { format!("path_{p}") } else { format!("_path_{p}") }).collect();
            let tys = vec!["String"; ctx.path_params.len()].join(", ");
            sig_args.push(format!("axum::extract::Path(({})): axum::extract::Path<({tys})>", names.join(", ")));
        }
    }
    if ctx.f.uri { sig_args.push("uri: axum::http::Uri".to_string()); }
    if ctx.f.headers { sig_args.push("headers: axum::http::HeaderMap".to_string()); }
    if ctx.f.csrf { sig_args.push("csrf_ext: Option<axum::Extension<crate::layers::CsrfToken>>".to_string()); }
    if ctx.f.multipart || ctx.f.form || ctx.f.raw_body { sig_args.push("raw_body: axum::body::Bytes".to_string()); }

    let mut out = String::new();
    let _ = writeln!(out, "pub async fn {hname}({}) -> axum::response::Response {{", sig_args.join(", "));
    if ir.route_uses_format_ext(route) && !ctx.used_path_params.is_empty() {
        if let Some(last_p) = ctx.path_params.last() {
            if ctx.used_path_params.contains(last_p) {
                let _ = writeln!(out, "    let path_{last_p} = crate::web_runtime::strip_format_ext(&path_{last_p}).to_string();");
            }
        }
    }
    if ctx.f.bag { out.push_str("    let mut __web_bag = crate::web_runtime::WebResponseBag::new();\n"); }
    if ctx.f.session {
        let m = if ctx.f.mut_session { "mut " } else { "" };
        let _ = writeln!(out, "    let {m}__session = crate::web_runtime::SessionStore::from_headers(&headers);");
    }
    if ctx.f.flash { out.push_str("    let mut __flash = crate::web_runtime::FlashStore::from_headers(&headers);\n"); }
    if ctx.f.format { out.push_str("    let __req_format = crate::web_runtime::detect_request_format(uri.path_and_query().map(|pq| pq.as_str()).unwrap_or(uri.path()), &headers);\n"); }
    if ctx.f.locale {
        out.push_str("    let __req_locale: crate::views::Locale = crate::web_runtime::query_param_value(uri.query(), \"locale\").as_deref().and_then(crate::views::Locale::from_str_opt).unwrap_or_else(|| headers.get(axum::http::header::ACCEPT_LANGUAGE).and_then(|v| v.to_str().ok()).map(crate::views::Locale::from_accept_language).unwrap_or(crate::views::Locale::DEFAULT));\n");
    }
    if ctx.f.multipart {
        out.push_str("    let __mp_ct = headers.get(axum::http::header::CONTENT_TYPE).and_then(|v| v.to_str().ok()).unwrap_or(\"\");\n");
        out.push_str("    let __multipart = crate::web_runtime::parse_multipart(__mp_ct, raw_body.clone(), crate::web_runtime::MAX_UPLOAD_BYTES).ok();\n");
    }
    if ctx.f.form {
        if ctx.f.multipart {
            out.push_str("    let __form_fields = __multipart.as_ref().map(|m| m.fields.clone()).unwrap_or_else(|| crate::web_runtime::parse_form_urlencoded(&raw_body));\n");
        } else {
            out.push_str("    let __form_fields = crate::web_runtime::parse_form_urlencoded(&raw_body);\n");
        }
    }
    out.push_str(&body_code);
    if !body_code.ends_with('\n') { out.push('\n'); }
    out.push_str("}\n");
    Some(out)
}

fn finish_expr(ctx: &WebCtx<'_>, resp_expr: &str) -> String {
    if !ctx.f.bag { return resp_expr.to_string(); }
    let mut s = format!("{{ let __res = {resp_expr}; ");
    if ctx.f.mut_session { s.push_str("__session.commit(&mut __web_bag); "); }
    if ctx.f.flash { s.push_str("__flash.commit(&mut __web_bag); "); }
    s.push_str("__web_bag.apply(__res) }");
    s
}

fn lower_block(ctx: &mut WebCtx<'_>, stmts: &[ruby_prism::Node<'_>], indent: usize, tail_resp: bool) -> Option<String> {
    let mut out = String::new();
    for (i, stmt) in stmts.iter().enumerate() {
        let piece = if i + 1 == stmts.len() && tail_resp { lower_tail_stmt(ctx, stmt, indent)? } else { lower_stmt(ctx, stmt, indent)? };
        out.push_str(&piece);
        if !piece.ends_with('\n') { out.push('\n'); }
    }
    Some(out)
}

fn lower_tail_stmt(ctx: &mut WebCtx<'_>, node: &ruby_prism::Node<'_>, indent: usize) -> Option<String> {
    let pad = " ".repeat(indent);
    if let Some(ret) = node.as_return_node() {
        let arg = ret.arguments()?.arguments().iter().next()?;
        let r = lower_response(ctx, &arg)?;
        return Some(format!("{pad}return {};", finish_expr(ctx, &r)));
    }
    if let Some(if_n) = node.as_if_node() { return lower_if(ctx, &if_n, indent, true); }
    if let Some(un_n) = node.as_unless_node() { return lower_unless(ctx, &un_n, indent, true); }
    if let Some(case_n) = node.as_case_node() { return lower_case(ctx, &case_n, indent, true); }
    if let Some(call) = node.as_call_node() {
        if call.receiver().is_none() && call.name().as_slice() == b"respond_to" { return lower_respond_to(ctx, &call, indent); }
    }
    let r = lower_response(ctx, node)?;
    Some(format!("{pad}{}", finish_expr(ctx, &r)))
}

fn lower_stmt(ctx: &mut WebCtx<'_>, node: &ruby_prism::Node<'_>, indent: usize) -> Option<String> {
    let pad = " ".repeat(indent);
    if let Some(lvar) = node.as_local_variable_write_node() {
        let name = std::str::from_utf8(lvar.name().as_slice()).ok()?.to_string();
        let (expr, ty) = lower_value_expr(ctx, &lvar.value())?;
        ctx.vars.insert(name.clone(), ty);
        return Some(format!("{pad}let {} = {expr};", safe_local_ident(&name)));
    }
    if let Some(ret) = node.as_return_node() {
        let arg = ret.arguments()?.arguments().iter().next()?;
        let r = lower_response(ctx, &arg)?;
        return Some(format!("{pad}return {};", finish_expr(ctx, &r)));
    }
    if let Some(if_n) = node.as_if_node() { return lower_if(ctx, &if_n, indent, false); }
    if let Some(un_n) = node.as_unless_node() { return lower_unless(ctx, &un_n, indent, false); }
    if let Some(case_n) = node.as_case_node() { return lower_case(ctx, &case_n, indent, false); }
    let call = node.as_call_node()?;
    if let Some(recv) = call.receiver().and_then(|r| r.as_call_node()) {
        if recv.receiver().is_none() && recv.arguments().is_none() {
            let (rname, cname) = (std::str::from_utf8(recv.name().as_slice()).ok()?, std::str::from_utf8(call.name().as_slice()).ok()?);
            let (pos, _) = split_call_args(&call)?;
            if rname == "session" && cname == "[]=" && pos.len() == 2 {
                let (k, v) = (prism_util::as_symbol_or_string(&pos[0])?, lower_string_expr(ctx, &pos[1])?);
                ctx.f.headers = true; ctx.f.bag = true; ctx.f.session = true; ctx.f.mut_session = true;
                return Some(format!("{pad}__session.set({}, {v});", rust_str(&k)));
            }
            if rname == "session" && cname == "delete" && pos.len() == 1 {
                let k = prism_util::as_symbol_or_string(&pos[0])?;
                ctx.f.headers = true; ctx.f.bag = true; ctx.f.session = true; ctx.f.mut_session = true;
                return Some(format!("{pad}__session.delete({});", rust_str(&k)));
            }
            if rname == "flash" && cname == "[]=" && pos.len() == 2 {
                let (k, v) = (prism_util::as_symbol_or_string(&pos[0])?, lower_string_expr(ctx, &pos[1])?);
                ctx.f.headers = true; ctx.f.bag = true; ctx.f.flash = true;
                return Some(format!("{pad}__flash.set_next({}, {v});", rust_str(&k)));
            }
        }
    }
    if call.receiver().is_none() && call.block().is_none() {
        let cname = std::str::from_utf8(call.name().as_slice()).ok()?;
        let (pos, kw) = split_call_args(&call)?;
        match cname {
            "delete_cookie" if pos.len() == 1 => {
                let k = prism_util::as_symbol_or_string(&pos[0])?;
                ctx.f.bag = true;
                return Some(format!("{pad}__web_bag.delete_cookie({});", rust_str(&k)));
            }
            "reset_session" => {
                ctx.f.headers = true; ctx.f.bag = true; ctx.f.session = true; ctx.f.mut_session = true;
                return Some(format!("{pad}__session.reset();"));
            }
            _ => {
                if let Some(code) = body_web_rails::lower_rails_stmt(ctx, cname, &pos, &kw, indent) {
                    return Some(code);
                }
            }
        }
    }
    None
}

fn lower_if(ctx: &mut WebCtx<'_>, if_n: &ruby_prism::IfNode<'_>, indent: usize, tail_resp: bool) -> Option<String> {
    let cond = lower_cond_expr(ctx, &if_n.predicate())?;
    let then_stmts: Vec<_> = if_n.statements().map(|s| s.body().iter().collect()).unwrap_or_default();
    let then_code = lower_block(ctx, &then_stmts, indent + 4, tail_resp)?;
    let pad = " ".repeat(indent);
    let mut out = format!("{pad}if {cond} {{\n{then_code}{pad}}}");
    if let Some(sub) = if_n.subsequent() {
        if let Some(else_n) = sub.as_else_node() {
            let stmts: Vec<_> = else_n.statements().map(|s| s.body().iter().collect()).unwrap_or_default();
            let _ = write!(out, " else {{\n{}{pad}}}", lower_block(ctx, &stmts, indent + 4, tail_resp)?);
        } else if let Some(elsif_n) = sub.as_if_node() {
            let _ = write!(out, " else {}", lower_if(ctx, &elsif_n, indent, tail_resp)?.trim_start());
        } else { return None; }
    }
    Some(out)
}

fn lower_unless(ctx: &mut WebCtx<'_>, un_n: &ruby_prism::UnlessNode<'_>, indent: usize, tail_resp: bool) -> Option<String> {
    let cond = lower_cond_expr(ctx, &un_n.predicate())?;
    let then_stmts: Vec<_> = un_n.statements().map(|s| s.body().iter().collect()).unwrap_or_default();
    let then_code = lower_block(ctx, &then_stmts, indent + 4, tail_resp)?;
    let pad = " ".repeat(indent);
    let mut out = format!("{pad}if !({cond}) {{\n{then_code}{pad}}}");
    if let Some(else_n) = un_n.else_clause() {
        let stmts: Vec<_> = else_n.statements().map(|s| s.body().iter().collect()).unwrap_or_default();
        let _ = write!(out, " else {{\n{}{pad}}}", lower_block(ctx, &stmts, indent + 4, tail_resp)?);
    }
    Some(out)
}

fn lower_case(ctx: &mut WebCtx<'_>, case_n: &ruby_prism::CaseNode<'_>, indent: usize, tail_resp: bool) -> Option<String> {
    let pred = lower_string_expr(ctx, &case_n.predicate()?)?;
    let (pad, arm_pad) = (" ".repeat(indent), " ".repeat(indent + 4));
    let mut out = format!("{pad}match ({pred}).as_str() {{\n");
    for cond in case_n.conditions().iter() {
        let when_n = cond.as_when_node()?;
        let mut pats = Vec::new();
        for c in when_n.conditions().iter() { pats.push(rust_str(&prism_util::as_symbol_or_string(&c)?)); }
        let stmts: Vec<_> = when_n.statements().map(|s| s.body().iter().collect()).unwrap_or_default();
        let _ = writeln!(out, "{arm_pad}{} => {{\n{}{arm_pad}}}", pats.join(" | "), lower_block(ctx, &stmts, indent + 8, tail_resp)?);
    }
    if let Some(else_n) = case_n.else_clause() {
        let stmts: Vec<_> = else_n.statements().map(|s| s.body().iter().collect()).unwrap_or_default();
        let _ = writeln!(out, "{arm_pad}_ => {{\n{}{arm_pad}}}", lower_block(ctx, &stmts, indent + 8, tail_resp)?);
    } else if tail_resp { let _ = writeln!(out, "{arm_pad}_ => axum::http::StatusCode::NOT_FOUND.into_response(),"); }
    else { let _ = writeln!(out, "{arm_pad}_ => {{}}"); }
    let _ = write!(out, "{pad}}}");
    Some(out)
}

fn lower_respond_to(ctx: &mut WebCtx<'_>, call: &ruby_prism::CallNode<'_>, indent: usize) -> Option<String> {
    let stmts = call.block()?.as_block_node()?.body()?.as_statements_node()?;
    ctx.f.uri = true; ctx.f.headers = true; ctx.f.format = true;
    let mut arms: BTreeMap<&'static str, String> = BTreeMap::new();
    for stmt in stmts.body().iter() {
        let fc = stmt.as_call_node()?;
        let fmt_key = match std::str::from_utf8(fc.name().as_slice()).ok()? { "turbo_stream" => "turbo_stream", "html" => "html", "json" => "json", "text" | "txt" | "plain" => "text", _ => return None };
        let fstmts: Vec<_> = fc.block()?.as_block_node()?.body()?.as_statements_node()?.body().iter().collect();
        arms.insert(fmt_key, lower_block(ctx, &fstmts, indent + 8, true)?);
    }
    let (pad, arm_pad) = (" ".repeat(indent), " ".repeat(indent + 4));
    let mut out = format!("{pad}match __req_format {{\n");
    if let Some(c) = arms.get("turbo_stream") { let _ = writeln!(out, "{arm_pad}\"turbo_stream\" => {{\n{c}{arm_pad}}}"); }
    if let Some(c) = arms.get("json") { let _ = writeln!(out, "{arm_pad}\"json\" => {{\n{c}{arm_pad}}}"); }
    if let Some(c) = arms.get("text") { let _ = writeln!(out, "{arm_pad}\"text\" => {{\n{c}{arm_pad}}}"); }
    if let Some(c) = arms.get("html") { let _ = writeln!(out, "{arm_pad}_ => {{\n{c}{arm_pad}}}"); }
    else { let _ = writeln!(out, "{arm_pad}_ => axum::http::StatusCode::NOT_ACCEPTABLE.into_response(),"); }
    let _ = write!(out, "{pad}}}");
    Some(out)
}

fn lower_response(ctx: &mut WebCtx<'_>, node: &ruby_prism::Node<'_>) -> Option<String> {
    let call = node.as_call_node()?;
    if call.receiver().is_some() || call.block().is_some() { return None; }
    let (pos, kw) = split_call_args(&call)?;
    let cname = std::str::from_utf8(call.name().as_slice()).ok()?;
    if cname == "send_file" { return body_http::lower_send_file_call(&call, &mut |n| lower_string_expr(ctx, n)); }
    if cname == "send_data" { return body_http::lower_send_data_call(&call, &mut |n| lower_string_expr(ctx, n)); }
    let resp = match cname {
        "head" => body_web_rails::lower_head_status(ctx, pos.first())?,
        "redirect_to" if pos.len() == 1 => {
            let url = lower_string_expr(ctx, &pos[0])?;
            let status = kw.get("status").and_then(parse_status_code).unwrap_or(302);
            let mut pre = String::new();
            for fkey in ["notice", "alert"] {
                if let Some(fnode) = kw.get(fkey) {
                    let fv = lower_string_expr(ctx, fnode)?;
                    ctx.f.headers = true; ctx.f.bag = true; ctx.f.flash = true;
                    let _ = write!(pre, "__flash.set_next({}, {fv}); ", rust_str(fkey));
                }
            }
            format!("{{ {pre}(axum::http::StatusCode::from_u16({status}).unwrap_or(axum::http::StatusCode::FOUND), [(axum::http::header::LOCATION, {url})]).into_response() }}")
        }
        "text" if pos.len() == 1 => {
            let body = lower_string_expr(ctx, &pos[0])?;
            let ct = match kw.get("content_type") { Some(n) => lower_string_expr(ctx, n)?, None => format!("{}.to_string()", rust_str("text/plain; charset=utf-8")) };
            format!("(axum::http::StatusCode::OK, [(axum::http::header::CONTENT_TYPE, {ct})], {body}).into_response()")
        }
        "render" => lower_render(ctx, &pos, &kw)?,
        _ => return None,
    };
    if let Some(hnode) = kw.get("headers") {
        return body_http::lower_response_headers_wrap(&resp, hnode, &mut |n| lower_string_expr(ctx, n));
    }
    Some(resp)
}

fn lower_render(ctx: &mut WebCtx<'_>, pos: &[ruby_prism::Node<'_>], kw: &BTreeMap<String, ruby_prism::Node<'_>>) -> Option<String> {
    let status = kw.get("status").and_then(parse_status_code).unwrap_or(200);
    if let Some(plain_n) = kw.get("plain") {
        let body = lower_string_expr(ctx, plain_n)?;
        return Some(format!("(axum::http::StatusCode::from_u16({status}).unwrap_or(axum::http::StatusCode::OK), [(axum::http::header::CONTENT_TYPE, \"text/plain; charset=utf-8\")], {body}).into_response()"));
    }
    if let Some(json_n) = kw.get("json") {
        let jexpr = lower_json_expr(ctx, json_n)?;
        return Some(format!("(axum::http::StatusCode::from_u16({status}).unwrap_or(axum::http::StatusCode::OK), axum::Json({jexpr})).into_response()"));
    }
    if let Some(ts_n) = kw.get("turbo_stream") {
        return Some(body_http::lower_turbo_stream_render(status, &lower_string_expr(ctx, ts_n)?));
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
            inserts.push(format!("locals.insert({}, {});", rust_str(&prism_util::as_symbol_or_string(&a.key())?), lower_string_expr(ctx, &a.value())?));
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
        Some(ct_n) => format!("(axum::http::StatusCode::from_u16({status}).unwrap_or(axum::http::StatusCode::OK), [(axum::http::header::CONTENT_TYPE, {})], html).into_response()", lower_string_expr(ctx, ct_n)?),
        None => format!("(axum::http::StatusCode::from_u16({status}).unwrap_or(axum::http::StatusCode::OK), axum::response::Html(html)).into_response()"),
    };
    Some(format!("{{ let {mut_kw}locals: std::collections::BTreeMap<&str, String> = std::collections::BTreeMap::new(); {} let html = {call_html}; {resp_tail} }}", inserts.join(" ")))
}

fn lower_cond_expr(ctx: &mut WebCtx<'_>, node: &ruby_prism::Node<'_>) -> Option<String> {
    if let Some(p) = node.as_parentheses_node() {
        if let Some(inner) = p.body().and_then(|b| b.as_statements_node()).and_then(|s| s.body().iter().next()) { return Some(format!("({})", lower_cond_expr(ctx, &inner)?)); }
    }
    if let Some(and_n) = node.as_and_node() { return Some(format!("({}) && ({})", lower_cond_expr(ctx, &and_n.left())?, lower_cond_expr(ctx, &and_n.right())?)); }
    if let Some(or_n) = node.as_or_node() { return Some(format!("({}) || ({})", lower_cond_expr(ctx, &or_n.left())?, lower_cond_expr(ctx, &or_n.right())?)); }
    if let Some(call) = node.as_call_node() {
        let cname = std::str::from_utf8(call.name().as_slice()).ok()?;
        if call.receiver().is_none() && call.arguments().is_none() {
            if let Some((expr, nh, nf)) = body_http::lower_http_cond_builtin(cname) {
                ctx.f.headers |= nh; if nf { ctx.f.uri = true; ctx.f.format = true; }
                return Some(expr);
            }
        }
        if cname == "!" { return Some(format!("!({})", lower_cond_expr(ctx, &call.receiver()?)?)); }
        if matches!(cname, "==" | "!=") {
            return Some(format!("({}) {cname} ({})", lower_string_expr(ctx, &call.receiver()?)?, lower_string_expr(ctx, &call.arguments()?.arguments().iter().next()?)?));
        }
        if matches!(cname, "nil?" | "present?" | "empty?") {
            let (rexpr, rty) = lower_value_expr(ctx, &call.receiver()?)?;
            return Some(match (cname, rty) {
                ("nil?", WType::OptStr | WType::OptInt | WType::Upload | WType::TraxUpload) => format!("({rexpr}).is_none()"),
                ("present?", WType::OptStr | WType::OptInt | WType::Upload | WType::TraxUpload) => format!("({rexpr}).is_some()"),
                ("empty?", WType::OptStr) => format!("({rexpr}).as_deref().unwrap_or(\"\").is_empty()"),
                ("nil?", WType::Str | WType::Int) => "false".to_string(),
                ("empty?", WType::Str) => format!("({rexpr}).is_empty()"),
                ("present?", WType::Str) => format!("!({rexpr}).is_empty()"),
                _ => return None,
            });
        }
    }
    let (expr, ty) = lower_value_expr(ctx, node)?;
    Some(match ty {
        WType::Bool => expr, WType::OptStr | WType::OptInt | WType::Upload | WType::TraxUpload => format!("({expr}).is_some()"),
        WType::Str | WType::Map => format!("!({expr}).is_empty()"),
        WType::Int => format!("({expr}) != 0"),
    })
}

pub(crate) fn lower_string_expr(ctx: &mut WebCtx<'_>, node: &ruby_prism::Node<'_>) -> Option<String> {
    let (expr, ty) = lower_value_expr(ctx, node)?;
    Some(match ty {
        WType::Str => expr, WType::OptStr => format!("({expr}).unwrap_or_default()"),
        WType::Int | WType::Bool => format!("({expr}).to_string()"),
        WType::OptInt => format!("({expr}).map(|n| n.to_string()).unwrap_or_default()"),
        WType::Upload | WType::TraxUpload => format!("({expr}).map(|u| u.filename).unwrap_or_default()"),
        WType::Map => format!("serde_json::to_string(&({expr})).unwrap_or_default()"),
    })
}

pub(crate) fn lower_json_expr(ctx: &mut WebCtx<'_>, node: &ruby_prism::Node<'_>) -> Option<String> {
    if let Some(h) = node.as_hash_node() {
        let mut kvs = Vec::new();
        for e in h.elements().iter() {
            let a = e.as_assoc_node()?;
            kvs.push(format!("{}: {}", rust_str(&prism_util::as_symbol_or_string(&a.key())?), lower_json_expr(ctx, &a.value())?));
        }
        return Some(format!("serde_json::json!({{ {} }})", kvs.join(", ")));
    }
    if let Some(arr) = node.as_array_node() {
        let mut elems = Vec::new();
        for e in arr.elements().iter() { elems.push(lower_json_expr(ctx, &e)?); }
        return Some(format!("serde_json::json!([{}])", elems.join(", ")));
    }
    if node.as_nil_node().is_some() { return Some("serde_json::Value::Null".to_string()); }
    let (expr, ty) = lower_value_expr(ctx, node)?;
    Some(match ty {
        WType::Upload => format!("({expr}).as_ref().map(|u| serde_json::json!({{ \"filename\": u.filename, \"content_type\": u.content_type, \"byte_size\": u.byte_size() }})).unwrap_or(serde_json::Value::Null)"),
        WType::TraxUpload => format!("({expr}).as_ref().map(|u| serde_json::json!({{ \"filename\": u.filename, \"content_type\": u.content_type, \"metadata\": u.metadata, \"size\": u.size, \"checksum\": u.checksum }})).unwrap_or(serde_json::Value::Null)"),
        _ => if expr.trim_start().starts_with('{') { format!("serde_json::Value::from({expr})") } else { format!("serde_json::json!({expr})") },
    })
}

pub(crate) fn lower_value_expr(ctx: &mut WebCtx<'_>, node: &ruby_prism::Node<'_>) -> Option<(String, WType)> {
    if let Some(p) = node.as_parentheses_node() {
        if let Some(inner) = p.body().and_then(|b| b.as_statements_node()).and_then(|s| s.body().iter().next()) { return lower_value_expr(ctx, &inner); }
    }
    if let Some(s) = prism_util::as_string(node).or_else(|| prism_util::as_symbol(node)) { return Some((format!("{}.to_string()", rust_str(&s)), WType::Str)); }
    if let Some(i) = prism_util::as_i64(node) { return Some((format!("{i}_i64"), WType::Int)); }
    if let Some(b) = prism_util::as_bool(node) { return Some((b.to_string(), WType::Bool)); }
    if node.as_nil_node().is_some() { return Some(("None::<String>".to_string(), WType::OptStr)); }
    if let Some(interp) = node.as_interpolated_string_node() {
        let (mut fmt, mut args) = (String::new(), Vec::new());
        for part in interp.parts().iter() {
            if let Some(sn) = part.as_string_node() {
                fmt.push_str(&std::str::from_utf8(sn.unescaped()).ok()?.replace('{', "{{").replace('}', "}}"));
            } else if let Some(emb) = part.as_embedded_statements_node() {
                fmt.push_str("{}");
                args.push(lower_string_expr(ctx, &emb.statements()?.body().iter().next()?)?);
            } else { return None; }
        }
        return Some((format!("format!({}, {})", rust_str(&fmt), args.join(", ")), WType::Str));
    }
    if let Some(or_n) = node.as_or_node() {
        let (le, lt) = lower_value_expr(ctx, &or_n.left())?;
        if lt == WType::OptStr { return Some((format!("({le}).unwrap_or_else(|| {})", lower_string_expr(ctx, &or_n.right())?), WType::Str)); }
        if lt == WType::OptInt {
            if let Some((re, WType::Int)) = lower_value_expr(ctx, &or_n.right()) { return Some((format!("({le}).unwrap_or({re})"), WType::Int)); }
            return Some((format!("({le}).map(|n| n.to_string()).unwrap_or_else(|| {})", lower_string_expr(ctx, &or_n.right())?), WType::Str));
        }
    }
    if let Some(lvar) = node.as_local_variable_read_node() {
        let name = std::str::from_utf8(lvar.name().as_slice()).ok()?;
        let ty = *ctx.vars.get(name)?;
        let ident = safe_local_ident(name);
        return Some((match ty { WType::Int | WType::OptInt | WType::Bool => ident, _ => format!("{ident}.clone()") }, ty));
    }
    lower_call_value(ctx, &node.as_call_node()?)
}

fn lower_call_value(ctx: &mut WebCtx<'_>, call: &ruby_prism::CallNode<'_>) -> Option<(String, WType)> {
    let cname = std::str::from_utf8(call.name().as_slice()).ok()?;
    let (pos, kw) = split_call_args(call)?;
    if let Some(recv) = call.receiver() {
        if let Some(rcall) = recv.as_call_node() {
            if rcall.receiver().is_none() && rcall.arguments().is_none() && cname == "[]" && pos.len() == 1 {
                let (rname, k) = (std::str::from_utf8(rcall.name().as_slice()).ok()?, prism_util::as_symbol_or_string(&pos[0])?);
                if rname == "params" {
                    if ctx.path_params.iter().any(|p| p == &k) { ctx.used_path_params.insert(k.clone()); return Some((format!("path_{k}.clone()"), WType::Str)); }
                    ctx.f.uri = true;
                    if !matches!(ctx.route.method, HttpMethod::Get | HttpMethod::Head) {
                        ctx.f.form = true;
                        return Some((format!("__form_fields.get({}).cloned().or_else(|| crate::web_runtime::query_param_value(uri.query(), {}))", rust_str(&k), rust_str(&k)), WType::OptStr));
                    }
                    return Some((format!("crate::web_runtime::query_param_value(uri.query(), {})", rust_str(&k)), WType::OptStr));
                }
                if rname == "session" { ctx.f.headers = true; ctx.f.session = true; return Some((format!("__session.get({}).map(str::to_string)", rust_str(&k)), WType::OptStr)); }
                if rname == "legacy_session" && ctx.ir.legacy_session.is_some() { ctx.f.headers = true; return Some((format!("crate::legacy_session::from_headers(&headers).and_then(|s| s.get({}).map(str::to_string))", rust_str(&k)), WType::OptStr)); }
                if rname == "flash" { ctx.f.headers = true; ctx.f.bag = true; ctx.f.flash = true; return Some((format!("__flash.take({})", rust_str(&k)), WType::OptStr)); }
            }
            if rcall.receiver().is_none() && rcall.arguments().is_none() {
                let rname = std::str::from_utf8(rcall.name().as_slice()).ok()?;
                if rname == "current_principal" && pos.is_empty() {
                    return match cname {
                        "sub" => Some(("current_principal.sub.clone()".to_string(), WType::Str)),
                        "role" => Some(("current_principal.role.clone()".to_string(), WType::Str)),
                        "jti" => Some(("current_principal.jti.clone()".to_string(), WType::Str)),
                        "pack" => Some(("current_principal.pack.clone()".to_string(), WType::OptStr)),
                        _ => None,
                    };
                }
                if rname == "credentials" && cname == "fetch" && pos.len() == 1 {
                    return Some((format!("crate::credentials::fetch({})", rust_str(&prism_util::as_symbol_or_string(&pos[0])?)), WType::OptStr));
                }
            }
        }
        if let Some(lvar) = recv.as_local_variable_read_node() {
            let vname = std::str::from_utf8(lvar.name().as_slice()).ok()?;
            let (vty, ident) = (*ctx.vars.get(vname)?, safe_local_ident(vname));
            if vty == WType::Upload {
                return match cname {
                    "filename" => Some((format!("{ident}.as_ref().map(|u| u.filename.clone()).unwrap_or_default()"), WType::Str)),
                    "content_type" => Some((format!("{ident}.as_ref().map(|u| u.content_type.clone()).unwrap_or_default()"), WType::Str)),
                    "byte_size" => Some((format!("{ident}.as_ref().map(|u| u.byte_size() as i64).unwrap_or(0_i64)"), WType::Int)),
                    "bytes" | "text" => Some((format!("{ident}.as_ref().map(|u| String::from_utf8_lossy(&u.bytes).into_owned()).unwrap_or_default()"), WType::Str)),
                    _ => None,
                };
            }
            if vty == WType::TraxUpload { return body_web_rails::lower_trax_upload_call(ctx, &ident, cname, &pos); }
            if vty == WType::Map && cname == "[]" && pos.len() == 1 {
                return Some((format!("{ident}.get({}).cloned()", rust_str(&prism_util::as_symbol_or_string(&pos[0])?)), WType::OptStr));
            }
        }
        if matches!(cname, "replace" | "gsub") {
            let recv_expr = lower_string_expr(ctx, &recv)?;
            return Some((body_http::lower_string_replace_call(&recv_expr, call, &mut |n| lower_string_expr(ctx, n))?, WType::Str));
        }
        if let Some(bc) = body_web_rails::lower_bcrypt_receiver_call(ctx, &recv, cname, &pos) {
            return Some(bc);
        }
        return None;
    }
    match cname {
        "cookie" if pos.len() == 1 => body_web_rails::lower_cookie_read(ctx, &pos, &kw),
        "encrypted_cookie" if pos.len() == 1 => {
            ctx.f.headers = true;
            Some((format!("crate::web_runtime::read_encrypted_cookie(&headers, {})", rust_str(&prism_util::as_symbol_or_string(&pos[0])?)), WType::OptStr))
        }
        "take_flash" => {
            ctx.f.headers = true; ctx.f.bag = true; ctx.f.flash = true;
            if let Some(knode) = pos.first() { Some((format!("__flash.take({})", rust_str(&prism_util::as_symbol_or_string(knode)?)), WType::OptStr)) }
            else { Some(("__flash.take_all()".to_string(), WType::Map)) }
        }
        "request_format" => { ctx.f.uri = true; ctx.f.headers = true; ctx.f.format = true; Some(("__req_format.to_string()".to_string(), WType::Str)) }
        "request_upload" if pos.len() == 1 => {
            ctx.f.headers = true; ctx.f.multipart = true;
            Some((format!("__multipart.as_ref().and_then(|m| m.files.get({}).cloned())", rust_str(&prism_util::as_symbol_or_string(&pos[0])?)), WType::Upload))
        }
        "file_text" if pos.len() == 1 => {
            let sym = prism_util::as_symbol_or_string(&pos[0])?;
            ctx.ir.embedded_files.iter().any(|ef| ef.as_name == sym && !ef.binary).then(|| (format!("{}.to_string()", embedded_file_const(&sym)), WType::Str))
        }
        "password_hash" if pos.len() == 1 => Some((format!("crate::auth::hash_password_default(&{}).unwrap_or_default()", lower_string_expr(ctx, &pos[0])?), WType::Str)),
        "password_verify" if pos.len() == 2 => Some((format!("crate::auth::verify_password({}.as_bytes(), &{})", lower_string_expr(ctx, &pos[0])?, lower_string_expr(ctx, &pos[1])?), WType::Bool)),
        "render_to_string" => Some((body_http::lower_render_to_string_call(ctx.ir, call, &mut |n| lower_string_expr(ctx, n))?, WType::Str)),
        "crc32" => Some((body_http::lower_http_builtin_i64(call, &mut |n| lower_string_expr(ctx, n))?, WType::Int)),
        other => {
            if let Some((expr, nh)) = body_http::lower_http_builtin_str(call, &mut |n| lower_string_expr(ctx, n)) {
                ctx.f.headers |= nh; return Some((expr, WType::Str));
            }
            if let Some((expr, nh, nf)) = body_http::lower_http_cond_builtin(other) {
                ctx.f.headers |= nh; if nf { ctx.f.uri = true; ctx.f.format = true; } return Some((expr, WType::Bool));
            }
            if let Some(rc) = body_web_rails::lower_rails_call_value(ctx, other, &pos, &kw) {
                return Some(rc);
            }
            let helper = ctx.ir.path_helpers.iter().find(|h| h.fn_name == other)?;
            if pos.len() != helper.params.len() { return None; }
            let mut args = Vec::new();
            for p in &pos { args.push(lower_string_expr(ctx, p)?); }
            let call_expr = format!("crate::routes::{other}({})", args.join(", "));
            Some((if helper.params.is_empty() { format!("{call_expr}.to_string()") } else { call_expr }, WType::Str))
        }
    }
}
