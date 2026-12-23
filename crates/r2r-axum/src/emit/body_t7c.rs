//! T7C DSL body lowering: SSE broadcasts, signed webhook delivery, and Web Push sends.
use crate::emit::body::{parse_status_code, rust_str, safe_local_ident, split_call_args};
use crate::ir::{AxumIr, RouteSpec};
use r2r_core::prism_util;
use std::collections::BTreeSet;
use std::fmt::Write as _;

/// Return true when a route body invokes a T7C runtime helper.
pub fn should_use_t7c_lowerer(_ir: &AxumIr, route: &RouteSpec) -> bool {
    let b = &route.body_source;
    b.contains("broadcast") || b.contains("deliver_webhook") || b.contains("send_web_push")
}
struct Ctx<'a> {
    ir: &'a AxumIr,
    path_params: Vec<String>,
    used_path_params: BTreeSet<String>,
    locals: BTreeSet<String>,
    needs_raw_body: bool,
    needs_headers: bool,
}
enum Action { Broadcast(String), Deliver(String), Push(String) }
fn raw_body_expr() -> String { "String::from_utf8_lossy(&raw_body).into_owned()".to_string() }
fn lower_name(ctx: &mut Ctx<'_>, name: &str) -> Option<String> {
    if ctx.locals.contains(name) { return Some(format!("{}.clone()", safe_local_ident(name))); }
    if matches!(name, "raw_body" | "body") { ctx.needs_raw_body = true; return Some(raw_body_expr()); }
    None
}
fn json_value(ctx: &mut Ctx<'_>, node: &ruby_prism::Node<'_>) -> Option<String> {
    if let Some(n) = prism_util::as_i64(node) { return Some(n.to_string()); }
    if let Some(b) = prism_util::as_bool(node) { return Some(b.to_string()); }
    if let Some(h) = node.as_hash_node() { return Some(format!("serde_json::json!({})", json_hash(ctx, &h)?)); }
    if let Some(kh) = node.as_keyword_hash_node() { return Some(format!("serde_json::json!({})", json_pairs(ctx, &kh)?)); }
    lower_string(ctx, node)
}
fn json_hash(ctx: &mut Ctx<'_>, h: &ruby_prism::HashNode<'_>) -> Option<String> {
    let mut pairs = Vec::new();
    for elem in h.elements().iter() {
        let assoc = elem.as_assoc_node()?;
        pairs.push(format!("{}: {}", rust_str(&prism_util::as_symbol_or_string(&assoc.key())?), json_value(ctx, &assoc.value())?));
    }
    Some(format!("{{ {} }}", pairs.join(", ")))
}
fn json_pairs(ctx: &mut Ctx<'_>, kh: &ruby_prism::KeywordHashNode<'_>) -> Option<String> {
    let mut pairs = Vec::new();
    for elem in kh.elements().iter() {
        let assoc = elem.as_assoc_node()?;
        pairs.push(format!("{}: {}", rust_str(&prism_util::as_symbol_or_string(&assoc.key())?), json_value(ctx, &assoc.value())?));
    }
    Some(format!("{{ {} }}", pairs.join(", ")))
}
fn lower_string(ctx: &mut Ctx<'_>, node: &ruby_prism::Node<'_>) -> Option<String> {
    if let Some(s) = prism_util::as_string(node) { return Some(format!("String::from({})", rust_str(&s))); }
    if let Some(s) = prism_util::as_symbol_or_string(node) { return Some(format!("String::from({})", rust_str(&s))); }
    if let Some(n) = prism_util::as_i64(node) { return Some(format!("String::from({})", rust_str(&n.to_string()))); }
    if let Some(b) = prism_util::as_bool(node) { return Some(format!("String::from({})", rust_str(if b { "true" } else { "false" }))); }
    if let Some(lv) = node.as_local_variable_read_node() {
        return lower_name(ctx, std::str::from_utf8(lv.name().as_slice()).ok()?);
    }
    if let Some(h) = node.as_hash_node() { return Some(format!("serde_json::json!({}).to_string()", json_hash(ctx, &h)?)); }
    if let Some(kh) = node.as_keyword_hash_node() { return Some(format!("serde_json::json!({}).to_string()", json_pairs(ctx, &kh)?)); }
    let call = node.as_call_node()?;
    let name = std::str::from_utf8(call.name().as_slice()).ok()?;
    if call.receiver().is_none() && matches!(name, "raw_body" | "body") { ctx.needs_raw_body = true; return Some(raw_body_expr()); }
    if name != "[]" { return None; }
    let recv = call.receiver()?.as_call_node()?;
    if recv.receiver().is_some() { return None; }
    let arg = call.arguments()?.arguments().iter().next()?;
    if recv.name().as_slice() == b"params" {
        let field = prism_util::as_symbol_or_string(&arg)?;
        if ctx.path_params.iter().any(|p| p == &field) { ctx.used_path_params.insert(field.clone()); return Some(format!("path_{field}.clone()")); }
        return None;
    }
    if recv.name().as_slice() == b"headers" {
        let header = prism_util::as_string(&arg).or_else(|| prism_util::as_symbol_or_string(&arg))?;
        ctx.needs_headers = true;
        return Some(format!("headers.get({}).and_then(|v| v.to_str().ok()).unwrap_or_default().to_string()", rust_str(&header)));
    }
    None
}
fn lower_action(ctx: &mut Ctx<'_>, call: &ruby_prism::CallNode<'_>) -> Option<Action> {
    let name = std::str::from_utf8(call.name().as_slice()).ok()?;
    let (pos, _kw) = split_call_args(call)?;
    match name {
        "broadcast" => {
            let channel = prism_util::as_symbol_or_string(pos.first()?)?;
            let ch = ctx.ir.t7c.channels.iter().find(|c| c.name == channel)?;
            let (topic, event, data) = if pos.len() >= 4 {
                (lower_string(ctx, &pos[1])?, lower_string(ctx, &pos[2])?, lower_string(ctx, &pos[3])?)
            } else if pos.len() == 3 {
                (format!("String::from({})", rust_str(&ch.name)), lower_string(ctx, &pos[1])?, lower_string(ctx, &pos[2])?)
            } else { return None; };
            Some(Action::Broadcast(format!("crate::routes::channels().publish({}, &({topic}), &({event}), {data})", rust_str(&channel))))
        }
        "deliver_webhook" => {
            if pos.len() == 3 {
                let wh = prism_util::as_symbol_or_string(pos.first()?)?;
                let (event, payload) = (lower_string(ctx, &pos[1])?, lower_string(ctx, &pos[2])?);
                return Some(Action::Deliver(format!("crate::webhooks::deliver_named_webhook({}, &({event}), &({payload}), None).await", rust_str(&wh))));
            }
            if pos.len() < 4 { return None; }
            let (url, secret) = (lower_string(ctx, &pos[0])?, lower_string(ctx, &pos[1])?);
            let (event, payload) = (lower_string(ctx, &pos[2])?, lower_string(ctx, &pos[3])?);
            let allow = pos.get(4).and_then(prism_util::as_bool).unwrap_or_else(|| ctx.ir.t7c.outbound_webhooks.iter().any(|w| w.allow_http_local));
            if allow {
                return Some(Action::Deliver(format!("crate::webhooks::deliver_webhook(&({url}), &({secret}), &({event}), &({payload}), \"X-Sokuryu-Signature\", \"X-Sokuryu-Timestamp\", \"X-Sokuryu-Event\", 10u64, true, None).await")));
            }
            Some(Action::Deliver(format!("crate::webhooks::deliver_webhook_default(&({url}), &({secret}), &({event}), &({payload})).await")))
        }
        "send_web_push" => {
            if pos.len() != 4 { return None; }
            let (endpoint, p256dh) = (lower_string(ctx, &pos[0])?, lower_string(ctx, &pos[1])?);
            let (auth, payload) = (lower_string(ctx, &pos[2])?, lower_string(ctx, &pos[3])?);
            Some(Action::Push(format!("(async {{ let __client = crate::routes::web_push_client()?; let __sub = crate::web_push::WebPushSubscription {{ endpoint: ({endpoint}), p256dh: ({p256dh}), auth: ({auth}) }}; __client.send(&__sub, ({payload}).as_bytes()).await }}).await")))
        }
        _ => None,
    }
}
fn json_response(ctx: &mut Ctx<'_>, call: &ruby_prism::CallNode<'_>) -> Option<(String, u16)> {
    let (pos, kw) = split_call_args(call)?;
    let status = kw.get("status").and_then(parse_status_code).unwrap_or(200);
    let body = if let Some(first) = pos.first() {
        if let Some(h) = first.as_hash_node() { format!("serde_json::json!({}).to_string()", json_hash(ctx, &h)?) }
        else if let Some(kh) = first.as_keyword_hash_node() { format!("serde_json::json!({}).to_string()", json_pairs(ctx, &kh)?) }
        else { lower_string(ctx, first)? }
    } else {
        let mut pairs = Vec::new();
        for (k, v) in &kw {
            if k != "status" { pairs.push(format!("{}: {}", rust_str(k), json_value(ctx, v)?)); }
        }
        format!("serde_json::json!({{ {} }}).to_string()", pairs.join(", "))
    };
    Some((body, status))
}
fn text_response(ctx: &mut Ctx<'_>, call: &ruby_prism::CallNode<'_>) -> Option<(String, u16)> {
    let (pos, kw) = split_call_args(call)?;
    Some((lower_string(ctx, pos.first()?)?, kw.get("status").and_then(parse_status_code).unwrap_or(200)))
}
fn lower_stmt(ctx: &mut Ctx<'_>, stmt: &ruby_prism::Node<'_>, out: &mut String) -> Option<()> {
    if let Some(lvar) = stmt.as_local_variable_write_node() {
        let name = std::str::from_utf8(lvar.name().as_slice()).ok()?.to_string();
        let val = lower_string(ctx, &lvar.value())?;
        let _ = writeln!(out, "    let {}: String = {val};", safe_local_ident(&name));
        ctx.locals.insert(name);
        return Some(());
    }
    let call = stmt.as_call_node()?;
    let name = std::str::from_utf8(call.name().as_slice()).ok()?;
    match lower_action(ctx, &call) {
        Some(Action::Broadcast(e)) => {
            let _ = writeln!(out, "    let _ = {e};");
            return Some(());
        }
        Some(Action::Deliver(e)) | Some(Action::Push(e)) => {
            let _ = writeln!(out, "    let __t7c = {e};");
            let _ = writeln!(out, "    if let Ok(ref __r) = __t7c {{ let _ = (&__r.status, &__r.headers, &__r.body); }}");
            return Some(());
        }
        None => {}
    }
    if name == "json" { let (body, _) = json_response(ctx, &call)?; let _ = writeln!(out, "    let _ = {body};"); return Some(()); }
    if name == "text" { let (body, _) = text_response(ctx, &call)?; let _ = writeln!(out, "    let _ = {body};"); return Some(()); }
    None
}
fn lower_tail(ctx: &mut Ctx<'_>, stmt: &ruby_prism::Node<'_>, out: &mut String) -> Option<()> {
    let call = stmt.as_call_node()?;
    let name = std::str::from_utf8(call.name().as_slice()).ok()?;
    match lower_action(ctx, &call) {
        Some(Action::Broadcast(e)) => {
            let _ = writeln!(out, "    let _ = {e};\n    IntoResponse::into_response(axum::http::StatusCode::NO_CONTENT)");
            return Some(());
        }
        Some(Action::Deliver(e)) | Some(Action::Push(e)) => {
            let _ = writeln!(out, "    match ({e}) {{");
            let _ = writeln!(out, "        Ok(ref __r) => {{ let _ = (&__r.status, &__r.headers, &__r.body); IntoResponse::into_response(axum::http::StatusCode::NO_CONTENT) }},");
            let _ = writeln!(out, "        Err(e) => IntoResponse::into_response((axum::http::StatusCode::BAD_GATEWAY, e)),");
            let _ = writeln!(out, "    }}");
            return Some(());
        }
        None => {}
    }
    if name == "json" {
        let (body, status) = json_response(ctx, &call)?;
        let _ = writeln!(out, "    IntoResponse::into_response((axum::http::StatusCode::from_u16({status}).unwrap_or(axum::http::StatusCode::OK), [(axum::http::header::CONTENT_TYPE, \"application/json\")], {body}))");
        return Some(());
    }
    if name == "text" {
        let (body, status) = text_response(ctx, &call)?;
        let _ = writeln!(out, "    IntoResponse::into_response((axum::http::StatusCode::from_u16({status}).unwrap_or(axum::http::StatusCode::OK), {body}))");
        return Some(());
    }
    if name == "status" {
        let (pos, _) = split_call_args(&call)?;
        let code = pos.first().and_then(parse_status_code)?;
        let _ = writeln!(out, "    IntoResponse::into_response(axum::http::StatusCode::from_u16({code}).unwrap_or(axum::http::StatusCode::NO_CONTENT))");
        return Some(());
    }
    None
}
fn parse_block<'a>(source: &'a str) -> Option<Vec<ruby_prism::Node<'a>>> {
    let wrapped = format!("__r2r_t7c {source}");
    let bytes: &'a [u8] = Box::leak(wrapped.into_bytes().into_boxed_slice());
    let parsed: &'a ruby_prism::ParseResult<'a> = Box::leak(Box::new(ruby_prism::parse(bytes)));
    if parsed.errors().next().is_some() { return None; }
    let call = parsed.node().as_program_node()?.statements().body().iter().next()?.as_call_node()?;
    let stmts = call.block()?.as_block_node()?.body()?.as_statements_node()?.body().iter().collect::<Vec<_>>();
    if stmts.is_empty() { None } else { Some(stmts) }
}
/// Emit a complete Axum handler for a route body that uses T7C helpers.
pub fn try_emit_handler(ir: &AxumIr, hname: &str, route: &RouteSpec) -> Option<String> {
    if route.body_source.trim().is_empty() { return None; }
    let stmts = parse_block(&route.body_source)?;
    let mut ctx = Ctx { ir, path_params: route.path_params(), used_path_params: BTreeSet::new(), locals: BTreeSet::new(), needs_raw_body: false, needs_headers: false };
    let mut body = String::new();
    for stmt in &stmts[..stmts.len() - 1] { lower_stmt(&mut ctx, stmt, &mut body)?; }
    lower_tail(&mut ctx, &stmts[stmts.len() - 1], &mut body)?;
    let mut sig = Vec::new();
    if !ctx.path_params.is_empty() && !ctx.used_path_params.is_empty() {
        if ctx.path_params.len() == 1 {
            let p = &ctx.path_params[0];
            sig.push(format!("axum::extract::Path(path_{p}): axum::extract::Path<String>"));
        } else {
            let names: Vec<String> = ctx.path_params.iter().map(|p| if ctx.used_path_params.contains(p) { format!("path_{p}") } else { format!("_path_{p}") }).collect();
            let tys = vec!["String"; ctx.path_params.len()].join(", ");
            sig.push(format!("axum::extract::Path(({})): axum::extract::Path<({tys})>", names.join(", ")));
        }
    }
    if ctx.needs_headers { sig.push("headers: axum::http::HeaderMap".to_string()); }
    if ctx.needs_raw_body { sig.push("raw_body: axum::body::Bytes".to_string()); }
    let mut out = String::new();
    let _ = writeln!(out, "pub async fn {hname}({}) -> axum::response::Response {{", sig.join(", "));
    out.push_str(&body);
    out.push_str("}\n");
    Some(out)
}
/// Emit the response body of an inbound signed webhook block.
pub fn emit_webhook_body(ir: &AxumIr, body_src: &str) -> String {
    let fallback = "    IntoResponse::into_response(axum::http::StatusCode::NO_CONTENT)\n".to_string();
    let Some(stmts) = parse_block(body_src) else { return fallback; };
    let mut ctx = Ctx { ir, path_params: Vec::new(), used_path_params: BTreeSet::new(), locals: BTreeSet::new(), needs_raw_body: true, needs_headers: true };
    let mut out = String::new();
    for stmt in &stmts[..stmts.len() - 1] {
        if lower_stmt(&mut ctx, stmt, &mut out).is_none() { return fallback; }
    }
    if lower_tail(&mut ctx, &stmts[stmts.len() - 1], &mut out).is_none() { return fallback; }
    out
}
