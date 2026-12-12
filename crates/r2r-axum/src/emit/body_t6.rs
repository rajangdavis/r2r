use crate::emit::body::{parse_status_code, rust_str, safe_local_ident, split_call_args};
use crate::ir::{AxumIr, RouteSpec};
use crate::ir_t6::CacheBackend;
use r2r_core::prism_util;
use r2r_jobs::JobsBackend;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

/// Returns `true` when `route` invokes any Trax T6 runtime helper (`cache`, `enqueue_job`,
/// `deliver_mail`, `storage_put`/`storage_get`/`storage_delete`).
pub fn should_use_t6_lowerer(_ir: &AxumIr, route: &RouteSpec) -> bool {
    let b = &route.body_source;
    b.contains("cache_fetch")
        || b.contains("cache.fetch")
        || b.contains("cache.read")
        || b.contains("cache.write")
        || b.contains("cache.delete")
        || b.contains("enqueue_job")
        || b.contains("deliver_mail")
        || b.contains("storage_put")
        || b.contains("storage_get")
        || b.contains("storage_delete")
}

struct T6Ctx<'a> {
    ir: &'a AxumIr,
    path_params: Vec<String>,
    used_path_params: BTreeSet<String>,
    locals: BTreeSet<String>,
    needs_raw_body: bool,
}

impl T6Ctx<'_> {
    fn cache_await(&self) -> &'static str {
        match self.ir.t6.cache.as_ref().map(|c| c.backend) {
            Some(CacheBackend::Mysql | CacheBackend::Postgres) => ".await",
            _ => "",
        }
    }

    fn jobs_await(&self) -> &'static str {
        if matches!(self.ir.jobs.backend, JobsBackend::Mysql | JobsBackend::Postgres) { ".await" } else { "" }
    }
}

/// Attempt to emit a complete Axum route handler for a route using T6 helpers.
pub fn try_emit_handler(ir: &AxumIr, hname: &str, route: &RouteSpec) -> Option<String> {
    if route.body_source.trim().is_empty() {
        return None;
    }
    let wrapped = format!("__r2r_route {}", route.body_source);
    let parsed = ruby_prism::parse(wrapped.as_bytes());
    if parsed.errors().next().is_some() {
        return None;
    }
    let call = parsed.node().as_program_node()?.statements().body().iter().next()?.as_call_node()?;
    let stmts: Vec<ruby_prism::Node<'_>> = call.block()?.as_block_node()?.body()?.as_statements_node()?.body().iter().collect();
    if stmts.is_empty() {
        return None;
    }

    let mut ctx = T6Ctx {
        ir,
        path_params: route.path_params(),
        used_path_params: BTreeSet::new(),
        locals: BTreeSet::new(),
        needs_raw_body: false,
    };
    let mut body = String::new();
    for stmt in &stmts[..stmts.len() - 1] {
        lower_stmt(&mut ctx, stmt, &mut body)?;
    }
    lower_tail(&mut ctx, &stmts[stmts.len() - 1], &mut body)?;

    let mut sig_args = Vec::new();
    if !ctx.path_params.is_empty() && !ctx.used_path_params.is_empty() {
        if ctx.path_params.len() == 1 {
            sig_args.push(format!("axum::extract::Path(path_{}): axum::extract::Path<String>", ctx.path_params[0]));
        } else {
            let names: Vec<String> = ctx.path_params.iter().map(|p| {
                if ctx.used_path_params.contains(p) { format!("path_{p}") } else { format!("_path_{p}") }
            }).collect();
            let tys = vec!["String"; ctx.path_params.len()].join(", ");
            sig_args.push(format!("axum::extract::Path(({})): axum::extract::Path<({tys})>", names.join(", ")));
        }
    }
    if ctx.needs_raw_body {
        sig_args.push("raw_body: axum::body::Bytes".to_string());
    }
    let mut out = String::new();
    let _ = writeln!(out, "pub async fn {hname}({}) -> axum::response::Response {{", sig_args.join(", "));
    out.push_str(&body);
    out.push_str("}\n");
    Some(out)
}

fn lower_str_expr(ctx: &mut T6Ctx<'_>, node: &ruby_prism::Node<'_>) -> Option<String> {
    if let Some(s) = prism_util::as_string(node) {
        return Some(format!("String::from({})", rust_str(&s)));
    }
    if let Some(s) = prism_util::as_symbol_or_string(node) {
        return Some(format!("String::from({})", rust_str(&s)));
    }
    if let Some(n) = prism_util::as_i64(node) {
        return Some(format!("String::from(\"{n}\")"));
    }
    if let Some(b) = prism_util::as_bool(node) {
        return Some(format!("String::from(\"{b}\")"));
    }
    if let Some(lv) = node.as_local_variable_read_node() {
        let name = std::str::from_utf8(lv.name().as_slice()).ok()?;
        if ctx.locals.contains(name) {
            return Some(format!("{}.clone()", safe_local_ident(name)));
        }
    }
    if let Some(call) = node.as_call_node() {
        if call.name().as_slice() == b"[]" {
            if let Some(recv) = call.receiver().and_then(|r| r.as_call_node()) {
                if recv.receiver().is_none() && recv.name().as_slice() == b"params" {
                    let arg = call.arguments()?.arguments().iter().next()?;
                    let field = prism_util::as_symbol_or_string(&arg)?;
                    if ctx.path_params.iter().any(|p| p == &field) {
                        ctx.used_path_params.insert(field.clone());
                        return Some(format!("path_{field}.clone()"));
                    }
                }
            }
        }
    }
    if let Some(h) = node.as_hash_node() {
        return lower_hash_to_json(ctx, &h);
    }
    if let Some(kh) = node.as_keyword_hash_node() {
        let mut pairs = Vec::new();
        for elem in kh.elements().iter() {
            let assoc = elem.as_assoc_node()?;
            let k = prism_util::as_symbol_or_string(&assoc.key())?;
            let v = lower_json_value(ctx, &assoc.value())?;
            pairs.push(format!("{}: {v}", rust_str(&k)));
        }
        return Some(format!("serde_json::json!({{ {} }}).to_string()", pairs.join(", ")));
    }
    None
}

fn lower_json_value(ctx: &mut T6Ctx<'_>, node: &ruby_prism::Node<'_>) -> Option<String> {
    if let Some(n) = prism_util::as_i64(node) {
        return Some(n.to_string());
    }
    if let Some(b) = prism_util::as_bool(node) {
        return Some(b.to_string());
    }
    lower_str_expr(ctx, node)
}

fn lower_hash_to_json(ctx: &mut T6Ctx<'_>, h: &ruby_prism::HashNode<'_>) -> Option<String> {
    let mut pairs = Vec::new();
    for elem in h.elements().iter() {
        let assoc = elem.as_assoc_node()?;
        let k = prism_util::as_symbol_or_string(&assoc.key())?;
        let v = lower_json_value(ctx, &assoc.value())?;
        pairs.push(format!("{}: {v}", rust_str(&k)));
    }
    Some(format!("serde_json::json!({{ {} }}).to_string()", pairs.join(", ")))
}

fn extract_ttl_opt(pos: &[ruby_prism::Node<'_>], kw: &BTreeMap<String, ruby_prism::Node<'_>>, pos_idx: usize) -> String {
    if let Some(v) = kw.get("ttl").or_else(|| kw.get("expires_in")) {
        if let Some(n) = prism_util::as_i64(v).filter(|&n| n > 0) {
            return format!("Some({n}u64)");
        }
    }
    if let Some(n) = pos.get(pos_idx).and_then(prism_util::as_i64).filter(|&n| n > 0) {
        return format!("Some({n}u64)");
    }
    "None".to_string()
}

fn is_cache_recv(call: &ruby_prism::CallNode<'_>) -> bool {
    call.receiver()
        .and_then(|r| r.as_call_node())
        .is_some_and(|r| r.receiver().is_none() && r.name().as_slice() == b"cache")
}

fn lower_t6_value_call(ctx: &mut T6Ctx<'_>, call: &ruby_prism::CallNode<'_>) -> Option<(String, &'static str)> {
    let name = std::str::from_utf8(call.name().as_slice()).ok()?;
    let (pos, kw) = split_call_args(call)?;
    if (name == "cache_fetch" && call.receiver().is_none()) || (name == "fetch" && is_cache_recv(call)) {
        if !ctx.ir.has_cache() { return None; }
        let key_expr = lower_str_expr(ctx, pos.first()?)?;
        let ttl_opt = extract_ttl_opt(&pos, &kw, 1);
        let blk = call.block()?.as_block_node()?;
        let blk_stmt = blk.body()?.as_statements_node()?.body().iter().last()?;
        let val_expr = lower_str_expr(ctx, &blk_stmt)?;
        let code = format!(
            "crate::cache::global().fetch::<String, _, _>(&({key_expr}), {ttl_opt}, || async move {{ Ok::<String, String>({val_expr}) }}).await.unwrap_or_default()"
        );
        return Some((code, "text"));
    }
    if name == "read" && is_cache_recv(call) {
        if !ctx.ir.has_cache() { return None; }
        let key_expr = lower_str_expr(ctx, pos.first()?)?;
        let aw = ctx.cache_await();
        return Some((format!("crate::cache::global().read::<String>(&({key_expr})){aw}"), "opt_text"));
    }
    if name == "write" && is_cache_recv(call) {
        if !ctx.ir.has_cache() { return None; }
        let key_expr = lower_str_expr(ctx, pos.first()?)?;
        let val_expr = lower_str_expr(ctx, pos.get(1)?)?;
        let ttl_opt = extract_ttl_opt(&pos, &kw, 2);
        let aw = ctx.cache_await();
        let code = format!("let _ = crate::cache::global().write(&({key_expr}), &({val_expr}), {ttl_opt}){aw};");
        return Some((code, "unit"));
    }
    if name == "delete" && is_cache_recv(call) {
        if !ctx.ir.has_cache() { return None; }
        let key_expr = lower_str_expr(ctx, pos.first()?)?;
        let aw = ctx.cache_await();
        return Some((format!("let _ = crate::cache::global().delete(&({key_expr})){aw};"), "unit"));
    }
    if name == "enqueue_job" && call.receiver().is_none() {
        if !ctx.ir.has_jobs() { return None; }
        let job_name = prism_util::as_symbol_or_string(pos.first()?)?;
        let payload = if let Some(p) = pos.get(1) {
            lower_str_expr(ctx, p)?
        } else if !kw.is_empty() {
            let mut pairs = Vec::new();
            for (k, v) in &kw {
                pairs.push(format!("{}: {}", rust_str(k), lower_json_value(ctx, v)?));
            }
            format!("serde_json::json!({{ {} }}).to_string()", pairs.join(", "))
        } else {
            r#"String::from("{}")"#.to_string()
        };
        let aw = ctx.jobs_await();
        let jlit = rust_str(&job_name);
        let code = format!(
            "crate::routes::job_store().enqueue(crate::jobs::job_queue_name({jlit}), {jlit}, &({payload}), crate::jobs::job_max_retries({jlit}), 0){aw}.unwrap_or(0)"
        );
        return Some((code, "job_id"));
    }
    if name == "deliver_mail" && call.receiver().is_none() {
        if !ctx.ir.has_jobs() { return None; }
        let mailer_name = prism_util::as_symbol_or_string(pos.first()?)?;
        let mail_name = prism_util::as_symbol_or_string(pos.get(1)?)?;
        let to_expr = lower_str_expr(ctx, pos.get(2)?)?;
        let mailer_spec = ctx.ir.jobs.mailers.iter().find(|m| m.name == mailer_name);
        let mail_spec = mailer_spec.and_then(|m| m.mails.iter().find(|x| x.name == mail_name));
        let from_str = mailer_spec.map(|m| m.from.as_str()).unwrap_or("noreply@trax.local");
        let subj_expr = match kw.get("subject") {
            Some(v) => lower_str_expr(ctx, v)?,
            None => format!("String::from({})", rust_str(mail_spec.map(|m| m.subject.as_str()).unwrap_or(&mail_name))),
        };
        let body_expr = match kw.get("body") {
            Some(v) => lower_str_expr(ctx, v)?,
            None => match pos.get(3) {
                Some(v) => lower_str_expr(ctx, v)?,
                None => format!("String::from({})", rust_str(mail_spec.map(|m| m.body.as_str()).unwrap_or(""))),
            },
        };
        let code = format!(
            "crate::jobs::deliver_mail_async(crate::routes::mail_inbox(), crate::jobs::MailMessage {{ id: 0, mailer: String::from({}), mail: String::from({}), from: String::from({}), subject: {subj_expr}, text_body: {body_expr}, html_body: String::new(), payload_json: serde_json::json!({{ \"to\": {to_expr} }}).to_string(), sent_at_unix: 0 }}).await",
            rust_str(&mailer_name), rust_str(&mail_name), rust_str(from_str),
        );
        return Some((code, "mail_res"));
    }
    if name == "storage_put" && call.receiver().is_none() {
        if !ctx.ir.has_storage() { return None; }
        let key_expr = lower_str_expr(ctx, pos.first()?)?;
        let data_node = pos.get(1)?;
        let bytes_expr = if data_node.as_call_node().is_some_and(|c| matches!(c.name().as_slice(), b"upload" | b"raw_body")) {
            ctx.needs_raw_body = true;
            "raw_body.as_ref()".to_string()
        } else {
            format!("({}).as_bytes()", lower_str_expr(ctx, data_node)?)
        };
        let code = format!("crate::storage::global().put(&({key_expr}), {bytes_expr}).await");
        return Some((code, "storage_obj"));
    }
    if name == "storage_get" && call.receiver().is_none() {
        if !ctx.ir.has_storage() { return None; }
        let key_expr = lower_str_expr(ctx, pos.first()?)?;
        return Some((format!("crate::storage::global().get(&({key_expr})).await"), "storage_bytes"));
    }
    if name == "storage_delete" && call.receiver().is_none() {
        if !ctx.ir.has_storage() { return None; }
        let key_expr = lower_str_expr(ctx, pos.first()?)?;
        return Some((format!("crate::storage::global().delete(&({key_expr})).await"), "storage_del"));
    }
    None
}

fn lower_stmt(ctx: &mut T6Ctx<'_>, stmt: &ruby_prism::Node<'_>, out: &mut String) -> Option<()> {
    if let Some(lvar) = stmt.as_local_variable_write_node() {
        let name = std::str::from_utf8(lvar.name().as_slice()).ok()?.to_string();
        let ident = safe_local_ident(&name);
        if let Some(call) = lvar.value().as_call_node() {
            if let Some((expr, kind)) = lower_t6_value_call(ctx, &call) {
                match kind {
                    "text" => { let _ = writeln!(out, "    let {ident}: String = {expr};"); }
                    "opt_text" => { let _ = writeln!(out, "    let {ident}: String = ({expr}).unwrap_or_default();"); }
                    "job_id" => { let _ = writeln!(out, "    let {ident}: String = ({expr}).to_string();"); }
                    "mail_res" => { let _ = writeln!(out, "    let {ident}: String = ({expr}).map(|m| m.id.to_string()).unwrap_or_default();"); }
                    "storage_obj" => { let _ = writeln!(out, "    let {ident}: String = ({expr}).map(|o| o.checksum_sha256).unwrap_or_default();"); }
                    "storage_bytes" => { let _ = writeln!(out, "    let {ident}: String = ({expr}).ok().and_then(|b| String::from_utf8(b).ok()).unwrap_or_default();"); }
                    _ => return None,
                }
                ctx.locals.insert(name);
                return Some(());
            }
        }
        let val = lower_str_expr(ctx, &lvar.value())?;
        let _ = writeln!(out, "    let {ident}: String = {val};");
        ctx.locals.insert(name);
        return Some(());
    }
    if let Some(call) = stmt.as_call_node() {
        let (expr, kind) = lower_t6_value_call(ctx, &call)?;
        if kind == "unit" {
            let _ = writeln!(out, "    {expr}");
        } else {
            let _ = writeln!(out, "    let _ = {expr};");
        }
        return Some(());
    }
    None
}

fn lower_tail(ctx: &mut T6Ctx<'_>, stmt: &ruby_prism::Node<'_>, out: &mut String) -> Option<()> {
    let call = stmt.as_call_node()?;
    if let Some((expr, kind)) = lower_t6_value_call(ctx, &call) {
        match kind {
            "text" => { let _ = writeln!(out, "    IntoResponse::into_response((axum::http::StatusCode::OK, {expr}))"); }
            "opt_text" => {
                let _ = writeln!(out, "    match {expr} {{");
                let _ = writeln!(out, "        Some(v) => IntoResponse::into_response((axum::http::StatusCode::OK, v)),");
                let _ = writeln!(out, "        None => IntoResponse::into_response(axum::http::StatusCode::NOT_FOUND),");
                let _ = writeln!(out, "    }}");
            }
            "unit" => {
                let _ = writeln!(out, "    {expr}");
                let _ = writeln!(out, "    IntoResponse::into_response(axum::http::StatusCode::NO_CONTENT)");
            }
            "job_id" => {
                let _ = writeln!(out, "    let __jid = {expr};");
                let _ = writeln!(out, "    IntoResponse::into_response((axum::http::StatusCode::ACCEPTED, [(axum::http::header::CONTENT_TYPE, \"application/json\")], serde_json::json!({{ \"job_id\": __jid }}).to_string()))");
            }
            "mail_res" => {
                let _ = writeln!(out, "    match {expr} {{");
                let _ = writeln!(out, "        Ok(msg) => IntoResponse::into_response((axum::http::StatusCode::ACCEPTED, [(axum::http::header::CONTENT_TYPE, \"application/json\")], serde_json::to_string(&msg).unwrap_or_default())),");
                let _ = writeln!(out, "        Err(e) => IntoResponse::into_response((axum::http::StatusCode::INTERNAL_SERVER_ERROR, e)),");
                let _ = writeln!(out, "    }}");
            }
            "storage_obj" => {
                let _ = writeln!(out, "    match {expr} {{");
                let _ = writeln!(out, "        Ok(obj) => IntoResponse::into_response((axum::http::StatusCode::CREATED, [(axum::http::header::CONTENT_TYPE, \"application/json\")], serde_json::to_string(&obj).unwrap_or_default())),");
                let _ = writeln!(out, "        Err(e) => IntoResponse::into_response((axum::http::StatusCode::BAD_REQUEST, e)),");
                let _ = writeln!(out, "    }}");
            }
            "storage_bytes" => {
                let _ = writeln!(out, "    match {expr} {{");
                let _ = writeln!(out, "        Ok(bytes) => IntoResponse::into_response((axum::http::StatusCode::OK, [(axum::http::header::CONTENT_TYPE, \"application/octet-stream\")], bytes)),");
                let _ = writeln!(out, "        Err(_) => IntoResponse::into_response(axum::http::StatusCode::NOT_FOUND),");
                let _ = writeln!(out, "    }}");
            }
            "storage_del" => {
                let _ = writeln!(out, "    match {expr} {{");
                let _ = writeln!(out, "        Ok(()) => IntoResponse::into_response(axum::http::StatusCode::NO_CONTENT),");
                let _ = writeln!(out, "        Err(e) => IntoResponse::into_response((axum::http::StatusCode::BAD_REQUEST, e)),");
                let _ = writeln!(out, "    }}");
            }
            _ => return None,
        }
        return Some(());
    }
    let name = std::str::from_utf8(call.name().as_slice()).ok()?;
    let (pos, kw) = split_call_args(&call)?;
    match name {
        "text" => {
            let body = lower_str_expr(ctx, pos.first()?)?;
            let status = kw.get("status").and_then(parse_status_code).unwrap_or(200);
            let _ = writeln!(out, "    IntoResponse::into_response((axum::http::StatusCode::from_u16({status}).unwrap_or(axum::http::StatusCode::OK), {body}))");
            Some(())
        }
        "render" => {
            let jval = kw.get("json")?;
            let body = lower_str_expr(ctx, jval)?;
            let status = kw.get("status").and_then(parse_status_code).unwrap_or(200);
            let _ = writeln!(out, "    IntoResponse::into_response((axum::http::StatusCode::from_u16({status}).unwrap_or(axum::http::StatusCode::OK), [(axum::http::header::CONTENT_TYPE, \"application/json\")], {body}))");
            Some(())
        }
        "head" => {
            let status = pos.first().and_then(parse_status_code).unwrap_or(204);
            let _ = writeln!(out, "    IntoResponse::into_response(axum::http::StatusCode::from_u16({status}).unwrap_or(axum::http::StatusCode::NO_CONTENT))");
            Some(())
        }
        _ => None,
    }
}
