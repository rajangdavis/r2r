//! CP5c & CP6-Pre route-body lowering: `rate_limited?`, `flash_now`, `webhook_post`, `web_push`, `params.expect`, `current_*`, `setting`, `request.*`, `request_query`, `urlsafe_base64`, `json_array`, `headers`.

use crate::emit::body::{embedded_file_const, rust_str, safe_local_ident, split_call_args};
use crate::emit::body_http;
use crate::emit::body_sql_expr::{lower_expr, lower_json_expr, Expr, SqlLowerCtx, VarType};
use crate::emit::body_sql_web;
use crate::emit::body_web::{lower_json_expr as lower_web_json_expr, lower_string_expr, lower_value_expr, WType, WebCtx};
use crate::ir::AxumIr;
use r2r_core::prism_util;
use r2r_core::types::ScalarType;
use std::collections::BTreeMap;

fn expect_spec(kw: &BTreeMap<String, ruby_prism::Node<'_>>) -> Option<String> {
    let mut parents = Vec::new();
    for (parent, node) in kw {
        let elems: Vec<_> = node.as_array_node()?.elements().iter().collect();
        let mut leaves = Vec::new();
        for elem in elems {
            if let Some(sym) = prism_util::as_symbol(&elem).or_else(|| prism_util::as_string(&elem)) {
                leaves.push(format!("({}, true)", rust_str(&sym)));
                continue;
            }
            let pairs: Vec<ruby_prism::Node<'_>> = if let Some(hash) = elem.as_hash_node() { hash.elements().iter().collect() } else if let Some(khash) = elem.as_keyword_hash_node() { khash.elements().iter().collect() } else { return None; };
            for pair in pairs {
                let assoc = pair.as_assoc_node()?;
                let leaf = prism_util::as_symbol_or_string(&assoc.key())?;
                prism_util::as_symbol(&assoc.value())?;
                leaves.push(format!("({}, true)", rust_str(&leaf)));
            }
        }
        parents.push(format!("({}, &[{}])", rust_str(parent), leaves.join(", ")));
    }
    Some(format!("&[{}]", parents.join(", ")))
}

/// Lower `setting(:sym)` into a typed Rust expression reading its env var with default fallback.
pub(crate) fn lower_setting_expr(ir: &AxumIr, sym: &str) -> Option<(String, ScalarType)> {
    let s = ir.settings.iter().find(|x| x.name == sym)?;
    let env = rust_str(&s.env);
    let (ty_name, init, deref, clone_sfx) = match s.ty {
        ScalarType::I64 => {
            let def = s.default.as_deref().and_then(|d| d.trim().parse::<i64>().ok()).unwrap_or(0);
            ("i64", format!("std::env::var({env}).ok().and_then(|v| v.parse::<i64>().ok()).unwrap_or({def}_i64)"), "*", "")
        }
        ScalarType::I32 => {
            let def = s.default.as_deref().and_then(|d| d.trim().parse::<i32>().ok()).unwrap_or(0);
            ("i32", format!("std::env::var({env}).ok().and_then(|v| v.parse::<i32>().ok()).unwrap_or({def}_i32)"), "*", "")
        }
        ScalarType::F64 => {
            let def = s.default.as_deref().and_then(|d| d.trim().parse::<f64>().ok()).unwrap_or(0.0);
            ("f64", format!("std::env::var({env}).ok().and_then(|v| v.parse::<f64>().ok()).unwrap_or({def:?}_f64)"), "*", "")
        }
        ScalarType::Bool => {
            let def = s.default.as_deref().map(|d| matches!(d.trim(), "1" | "true" | "TRUE")).unwrap_or(false);
            ("bool", format!("std::env::var({env}).map(|v| matches!(v.as_str(), \"1\" | \"true\" | \"TRUE\")).unwrap_or({def})"), "*", "")
        }
        ScalarType::String => {
            let def = rust_str(s.default.as_deref().unwrap_or(""));
            ("String", format!("std::env::var({env}).unwrap_or_else(|_| {def}.to_string())"), "", ".clone()")
        }
    };
    let code = format!(
        "{{ #[cfg(not(test))] fn __get() -> {ty_name} {{ static __SET: std::sync::OnceLock<{ty_name}> = std::sync::OnceLock::new(); {deref}__SET.get_or_init(|| {init}){clone_sfx} }} #[cfg(test)] fn __get() -> {ty_name} {{ {init} }} __get() }}"
    );
    Some((code, s.ty))
}

/// Lower `request.remote_ip`, `request.get?`, `request.head?` in the web route lowerer.
pub(crate) fn lower_web_request_call(
    ctx: &mut WebCtx<'_>,
    recv: &ruby_prism::Node<'_>,
    cname: &str,
    pos: &[ruby_prism::Node<'_>],
) -> Option<(String, WType)> {
    let rcall = recv.as_call_node()?;
    if rcall.receiver().is_some() || rcall.arguments().is_some() || rcall.name().as_slice() != b"request" || !pos.is_empty() {
        return None;
    }
    match cname {
        "remote_ip" => {
            ctx.f.headers = true;
            Some((body_http::request_ip_expr(ctx.ir.cp5c.trust_forwarded_for), WType::Str))
        }
        "get?" => Some(("method == axum::http::Method::GET".to_string(), WType::Bool)),
        "head?" => Some(("method == axum::http::Method::HEAD".to_string(), WType::Bool)),
        _ => None,
    }
}

/// Collect `(key_expr, val_expr)` pairs from `headers "K" => v, ...` or `headers({ ... })`.
pub(crate) fn collect_header_pairs(
    pos: &[ruby_prism::Node<'_>],
    kw: &BTreeMap<String, ruby_prism::Node<'_>>,
    lower_str: &mut dyn FnMut(&ruby_prism::Node<'_>) -> Option<String>,
) -> Option<Vec<(String, String)>> {
    let mut pairs = Vec::new();
    if !kw.is_empty() && pos.is_empty() {
        for (k, v) in kw {
            pairs.push((format!("{}.to_string()", rust_str(k)), lower_str(v)?));
        }
        return Some(pairs);
    }
    if kw.is_empty() && pos.len() == 1 {
        let elems: Vec<_> = if let Some(h) = pos[0].as_hash_node() {
            h.elements().iter().collect()
        } else if let Some(kh) = pos[0].as_keyword_hash_node() {
            kh.elements().iter().collect()
        } else {
            return None;
        };
        for e in elems {
            let a = e.as_assoc_node()?;
            let k_expr = if let Some(k) = prism_util::as_symbol_or_string(&a.key()) {
                format!("{}.to_string()", rust_str(&k))
            } else {
                lower_str(&a.key())?
            };
            pairs.push((k_expr, lower_str(&a.value())?));
        }
        return (!pairs.is_empty()).then_some(pairs);
    }
    None
}

/// Lower `headers "K" => v` statement in `WebCtx` via `__web_bag.set_header(...)`.
pub(crate) fn lower_web_headers_stmt(
    ctx: &mut WebCtx<'_>,
    pos: &[ruby_prism::Node<'_>],
    kw: &BTreeMap<String, ruby_prism::Node<'_>>,
    indent: usize,
) -> Option<String> {
    let pairs = collect_header_pairs(pos, kw, &mut |n| lower_string_expr(ctx, n))?;
    ctx.f.bag = true;
    let pad = " ".repeat(indent);
    let lines: Vec<String> = pairs.into_iter().map(|(k, v)| format!("{pad}__web_bag.set_header({k}, {v});")).collect();
    Some(lines.join("\n"))
}

/// Lower a CP5c / CP6-Pre helper call appearing in a web route body.
pub(crate) fn lower_value(ctx: &mut WebCtx<'_>, cname: &str, pos: &[ruby_prism::Node<'_>], kw: &BTreeMap<String, ruby_prism::Node<'_>>) -> Option<(String, WType)> {
    if let Some(spec) = ctx.ir.cp5c.currents.iter().find(|c| c.reader == cname) {
        if !pos.is_empty() { return None; }
        ctx.f.headers = true;
        return Some((format!("crate::cp5c_rt::{}(&headers)", spec.reader), WType::OptStr));
    }
    match cname {
        "setting" if pos.len() == 1 && kw.is_empty() => {
            let sym = prism_util::as_symbol_or_string(&pos[0])?;
            let (code, ty) = lower_setting_expr(ctx.ir, &sym)?;
            let wty = match ty { ScalarType::I64 | ScalarType::I32 => WType::Int, ScalarType::Bool => WType::Bool, _ => WType::Str };
            Some((code, wty))
        }
        "request_query" if pos.is_empty() && kw.is_empty() => {
            ctx.f.uri = true;
            Some(("uri.query().unwrap_or(\"\").to_string()".to_string(), WType::Str))
        }
        "urlsafe_base64" if kw.is_empty() && pos.len() <= 1 => {
            if pos.is_empty() {
                return Some(("crate::web_runtime::r2r_urlsafe_base64_random(16)".to_string(), WType::Str));
            }
            let (expr, ty) = lower_value_expr(ctx, &pos[0])?;
            let code = match ty {
                WType::Int => format!("crate::web_runtime::r2r_urlsafe_base64_random(({expr}).max(0) as usize)"),
                WType::OptInt => format!("crate::web_runtime::r2r_urlsafe_base64_random(({expr}).unwrap_or(16).max(0) as usize)"),
                _ => {
                    let s = lower_string_expr(ctx, &pos[0])?;
                    format!("crate::web_runtime::r2r_urlsafe_encode64(&({s}))")
                }
            };
            Some((code, WType::Str))
        }
        "json_array" if pos.len() == 1 && kw.is_empty() => {
            if let Some(arr) = pos[0].as_array_node() {
                let mut items = Vec::new();
                for elem in arr.elements().iter() {
                    if elem.as_hash_node().is_some() || elem.as_keyword_hash_node().is_some() || elem.as_array_node().is_some() {
                        items.push(format!("({}).to_string()", lower_web_json_expr(ctx, &elem)?));
                    } else {
                        items.push(lower_string_expr(ctx, &elem)?);
                    }
                }
                return if items.is_empty() { Some(("\"[]\".to_string()".to_string(), WType::Str)) }
                else { Some((format!("format!(\"[{{}}]\", [{}].join(\",\"))", items.join(", ")), WType::Str)) };
            }
            let s = lower_string_expr(ctx, &pos[0])?;
            Some((format!("format!(\"[{{}}]\", {s})"), WType::Str))
        }
        "flash_now" => {
            let (key, node) = kw.iter().next()?;
            if kw.len() != 1 || (key != "notice" && key != "alert") { return None; }
            let message = lower_string_expr(ctx, node)?;
            Some((format!("crate::cp5c_rt::flash_now_message(&({message}))"), WType::Str))
        }
        "rate_limited?" if pos.len() == 1 => {
            let key = lower_string_expr(ctx, &pos[0])?;
            let to = kw.get("to").and_then(prism_util::as_i64)?.max(1) as u64;
            let within = kw.get("within").and_then(prism_util::as_i64)?.max(1) as u64;
            ctx.f.headers = true;
            Some((format!("crate::cp5c_rt::rate_limited(&headers, &({key}), {to}, {within})"), WType::Bool))
        }
        "webhook_post" if pos.len() == 2 => {
            let url = lower_string_expr(ctx, &pos[0])?;
            let payload = lower_string_expr(ctx, &pos[1])?;
            Some((format!("crate::cp5c_rt::webhook_post(&({url}), &({payload})).await"), WType::OptStr))
        }
        "web_push" if pos.len() == 7 => {
            let mut args = Vec::new();
            for node in pos { args.push(format!("&({})", lower_string_expr(ctx, node)?)); }
            Some((format!("crate::cp5c_rt::web_push_send({}).await", args.join(", ")), WType::Int))
        }
        "expect_params" if !kw.is_empty() => {
            let spec = expect_spec(kw)?;
            ctx.f.uri = true;
            ctx.f.form = true;
            Some((format!("{{ match crate::cp5c_rt::expect_params(&__form_fields, uri.query(), {spec}) {{ Ok(map) => map, Err(resp) => return resp }} }}"), WType::Map))
        }
        _ => None,
    }
}

/// Lower CP6-Pre builtins (`setting`, `request.*`, `request_query`, `urlsafe_base64`, `json_object`, `json_array`, `render_to_string(..., from:)`, `file_text`, `map { |x| json_object(...) }`) inside SQL/unified route bodies.
pub(crate) fn try_lower_sql_call(
    ctx: &mut SqlLowerCtx<'_>,
    call: &ruby_prism::CallNode<'_>,
    env: &BTreeMap<String, VarType>,
) -> Option<Expr> {
    let cname = std::str::from_utf8(call.name().as_slice()).ok()?;
    if let Some(recv) = call.receiver() {
        if let Some(rcall) = recv.as_call_node() {
            if rcall.receiver().is_none() && rcall.arguments().is_none() && rcall.name().as_slice() == b"request" && call.arguments().is_none() && call.block().is_none() {
                return match cname {
                    "remote_ip" => {
                        ctx.uses_headers = true;
                        Some(Expr { code: body_http::request_ip_expr(ctx.ir.cp5c.trust_forwarded_for), ty: VarType::Scalar(ScalarType::String), is_str_lit: false })
                    }
                    "get?" => Some(Expr { code: "method == axum::http::Method::GET".to_string(), ty: VarType::Scalar(ScalarType::Bool), is_str_lit: false }),
                    "head?" => Some(Expr { code: "method == axum::http::Method::HEAD".to_string(), ty: VarType::Scalar(ScalarType::Bool), is_str_lit: false }),
                    _ => None,
                };
            }
        }
        if cname == "map" && call.arguments().is_none() {
            if let Some(block) = call.block().and_then(|b| b.as_block_node()) {
                let body_stmts: Vec<_> = block.body()?.as_statements_node()?.body().iter().collect();
                if body_stmts.len() == 1 {
                    if let Some(inner_call) = body_stmts[0].as_call_node() {
                        if inner_call.receiver().is_none() && inner_call.name().as_slice() == b"json_object" {
                            let recv_e = lower_expr(ctx, &recv, env)?;
                            let item_ty = match recv_e.ty {
                                VarType::ListRecord(r) => VarType::Record(r),
                                VarType::ListModelRow { model, assoc } => VarType::ModelRow { model, assoc },
                                _ => return None,
                            };
                            let params = block.parameters()?.as_block_parameters_node()?.parameters()?;
                            let mut reqs = params.requireds().iter();
                            let pname = std::str::from_utf8(reqs.next()?.as_required_parameter_node()?.name().as_slice()).ok()?.to_string();
                            if reqs.next().is_some() { return None; }
                            let pident = safe_local_ident(&pname);
                            let mut inner_env = env.clone();
                            inner_env.insert(pname, item_ty);
                            let jobj = lower_sql_json_object(ctx, &inner_call, &inner_env)?;
                            return Some(Expr {
                                code: format!("{}.iter().map(|{pident}| {jobj}).collect::<Vec<String>>()", recv_e.code),
                                ty: VarType::ListScalar(ScalarType::String),
                                is_str_lit: false,
                            });
                        }
                    }
                }
            }
        }
        return None;
    }
    if call.block().is_some() { return None; }
    let (pos, kw) = split_call_args(call)?;
    match cname {
        "setting" if pos.len() == 1 && kw.is_empty() => {
            let sym = prism_util::as_symbol_or_string(&pos[0])?;
            let (code, ty) = lower_setting_expr(ctx.ir, &sym)?;
            Some(Expr { code, ty: VarType::Scalar(ty), is_str_lit: false })
        }
        "request_query" if pos.is_empty() && kw.is_empty() => Some(Expr {
            code: "uri.query().unwrap_or(\"\").to_string()".to_string(),
            ty: VarType::Scalar(ScalarType::String),
            is_str_lit: false,
        }),
        "urlsafe_base64" if kw.is_empty() && pos.len() <= 1 => {
            if pos.is_empty() {
                return Some(Expr { code: "crate::web_runtime::r2r_urlsafe_base64_random(16)".to_string(), ty: VarType::Scalar(ScalarType::String), is_str_lit: false });
            }
            let arg = lower_expr(ctx, &pos[0], env)?;
            let code = match arg.ty {
                VarType::Scalar(ScalarType::I64 | ScalarType::I32) | VarType::U64 => format!("crate::web_runtime::r2r_urlsafe_base64_random(({}).max(0) as usize)", arg.code),
                _ => {
                    let s = body_sql_web::lower_string_expr(ctx, &pos[0], env)?;
                    format!("crate::web_runtime::r2r_urlsafe_encode64(&({s}))")
                }
            };
            Some(Expr { code, ty: VarType::Scalar(ScalarType::String), is_str_lit: false })
        }
        "json_object" => Some(Expr {
            code: lower_sql_json_object(ctx, call, env)?,
            ty: VarType::Scalar(ScalarType::String),
            is_str_lit: false,
        }),
        "json_array" if pos.len() == 1 && kw.is_empty() => {
            if let Some(arr) = pos[0].as_array_node() {
                let mut items = Vec::new();
                for elem in arr.elements().iter() {
                    if elem.as_hash_node().is_some() || elem.as_keyword_hash_node().is_some() || elem.as_array_node().is_some() {
                        items.push(format!("({}).to_string()", lower_json_expr(ctx, &elem, env)?));
                    } else {
                        items.push(body_sql_web::lower_string_expr(ctx, &elem, env)?);
                    }
                }
                let code = if items.is_empty() { "\"[]\".to_string()".to_string() } else { format!("format!(\"[{{}}]\", [{}].join(\",\"))", items.join(", ")) };
                return Some(Expr { code, ty: VarType::Scalar(ScalarType::String), is_str_lit: false });
            }
            let e = lower_expr(ctx, &pos[0], env)?;
            let code = match e.ty {
                VarType::ListScalar(ScalarType::String) => format!("format!(\"[{{}}]\", ({}).join(\",\"))", e.code),
                VarType::JsonValue | VarType::ListRecord(_) | VarType::ListModelRow { .. } => format!("serde_json::to_string(&({})).unwrap_or_else(|_| \"[]\".to_string())", e.code),
                _ => return None,
            };
            Some(Expr { code, ty: VarType::Scalar(ScalarType::String), is_str_lit: false })
        }
        "render_to_string" => {
            let from_val = match kw.get("from") {
                Some(fnode) => {
                    let e = lower_expr(ctx, fnode, env)?;
                    Some(format!("serde_json::to_value(&({})).unwrap_or(serde_json::Value::Null)", e.code))
                }
                None => None,
            };
            let code = body_http::lower_render_to_string_with_from(
                ctx.ir,
                call,
                from_val,
                &mut |n| body_sql_web::lower_string_expr(ctx, n, env),
            )?;
            Some(Expr { code, ty: VarType::Scalar(ScalarType::String), is_str_lit: false })
        }
        "file_text" if pos.len() == 1 && kw.is_empty() => {
            let sym = prism_util::as_symbol_or_string(&pos[0])?;
            ctx.ir.embedded_files.iter().any(|ef| ef.as_name == sym && !ef.binary).then(|| Expr {
                code: format!("{}.to_string()", embedded_file_const(&sym)),
                ty: VarType::Scalar(ScalarType::String),
                is_str_lit: false,
            })
        }
        _ => None,
    }
}

fn lower_sql_json_object(
    ctx: &mut SqlLowerCtx<'_>,
    call: &ruby_prism::CallNode<'_>,
    env: &BTreeMap<String, VarType>,
) -> Option<String> {
    let (pos, kw) = split_call_args(call)?;
    if let Some(p0) = pos.first() {
        return Some(format!("({}).to_string()", lower_json_expr(ctx, p0, env)?));
    }
    if !kw.is_empty() {
        let mut kvs = Vec::with_capacity(kw.len());
        for (k, v) in &kw {
            kvs.push(format!("{}: {}", rust_str(k), lower_json_expr(ctx, v, env)?));
        }
        return Some(format!("serde_json::json!({{ {} }}).to_string()", kvs.join(", ")));
    }
    Some("\"{}\".to_string()".to_string())
}

/// Inject `method: axum::http::Method` into an emitted Axum handler signature when its body checks `method ==`.
pub(crate) fn inject_method_extractor_if_needed(handler: String) -> String {
    if !handler.contains("method == axum::http::Method::") || handler.contains("method: axum::http::Method") {
        return handler;
    }
    let Some(open_idx) = handler.find('(') else { return handler; };
    let rest = &handler[open_idx + 1..];
    let sep = if rest.starts_with(')') { "" } else { ", " };
    format!("{}(method: axum::http::Method{sep}{rest}", &handler[..open_idx])
}

/// True when a body calls a CP5c or CP6-Pre route helper handled by this lowerer.
pub(crate) fn body_uses_cp5c(b: &str) -> bool {
    b.contains("rate_limited?")
        || b.contains("flash_now(")
        || b.contains("webhook_post(")
        || b.contains("web_push(")
        || b.contains("expect_params(")
        || b.contains("params.expect(")
        || b.contains("setting(")
        || b.contains("request.remote_ip")
        || b.contains("request.get?")
        || b.contains("request.head?")
        || b.contains("request_query")
        || b.contains("urlsafe_base64")
        || b.contains("json_array(")
        || b.contains("headers ")
        || b.contains("headers(")
        || b.contains("html(")
        || b.contains("from:")
}
