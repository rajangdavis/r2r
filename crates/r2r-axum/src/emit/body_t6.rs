use crate::emit::body::{parse_status_code, rust_str, safe_local_ident, split_call_args};
use crate::emit::body_sql_expr::{SqlLowerCtx, VarType};
use crate::emit::body_sql_web::{assemble_handler, lower_web_response};
use crate::ir::{AxumIr, RouteSpec};
use crate::ir_t6::CacheBackend;
use r2r_core::prism_util;
use r2r_jobs::JobsBackend;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

/// Returns `true` when `route` invokes any Sokuryu T6 runtime helper (`cache`, `enqueue_job`,
/// `deliver_mail`, `storage_put`/`storage_get`/`storage_delete`).
pub fn should_use_t6_lowerer(_ir: &AxumIr, route: &RouteSpec) -> bool {
    let b = &route.body_source;
    if crate::emit::jobs_dispatch::body_uses_jobs_forms(b) {
        return true;
    }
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
        || b.contains("storage_presign_")
        || b.contains("storage_analyze")
        || b.contains("storage_metadata")
        || b.contains("storage.")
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
    if crate::emit::jobs_dispatch::body_uses_jobs_forms(&route.body_source) {
        if let Some(handler) = try_emit_jobs_handler(ir, hname, route) {
            return Some(handler);
        }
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

fn duration_or_i64_secs(node: &ruby_prism::Node<'_>) -> Option<i64> {
    if let Some(n) = prism_util::as_i64(node) {
        return Some(n);
    }
    r2r_core::parse_duration_node(node).ok().flatten().and_then(|d| d.secs_exact())
}

fn extract_ttl_opt(pos: &[ruby_prism::Node<'_>], kw: &BTreeMap<String, ruby_prism::Node<'_>>, pos_idx: usize) -> String {
    if let Some(v) = kw.get("ttl").or_else(|| kw.get("expires_in")) {
        if let Some(n) = duration_or_i64_secs(v).filter(|&n| n > 0) {
            return format!("Some({n}u64)");
        }
    }
    if let Some(n) = pos.get(pos_idx).and_then(duration_or_i64_secs).filter(|&n| n > 0) {
        return format!("Some({n}u64)");
    }
    "None".to_string()
}

fn is_cache_recv(call: &ruby_prism::CallNode<'_>) -> bool {
    call.receiver()
        .and_then(|r| r.as_call_node())
        .is_some_and(|r| r.receiver().is_none() && r.name().as_slice() == b"cache")
}

fn is_storage_recv(call: &ruby_prism::CallNode<'_>) -> bool {
    call.receiver()
        .and_then(|r| r.as_call_node())
        .is_some_and(|r| r.receiver().is_none() && r.name().as_slice() == b"storage")
}

fn opt_str_arg(ctx: &mut T6Ctx<'_>, kw: &BTreeMap<String, ruby_prism::Node<'_>>, key: &str) -> String {
    kw.get(key)
        .and_then(|v| lower_str_expr(ctx, v))
        .map(|e| format!("Some({e})"))
        .unwrap_or_else(|| "None".to_string())
}

fn opt_u64_arg(kw: &BTreeMap<String, ruby_prism::Node<'_>>, key: &str) -> String {
    kw.get(key)
        .and_then(duration_or_i64_secs)
        .filter(|&n| n >= 0)
        .map(|n| format!("Some({n}u64)"))
        .unwrap_or_else(|| "None".to_string())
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
        let has_ext = kw.contains_key("race_condition_ttl") || kw.contains_key("version") || kw.contains_key("namespace") || kw.contains_key("force");
        let code = if has_ext {
            let race_opt = opt_u64_arg(&kw, "race_condition_ttl");
            let ver_opt = opt_str_arg(ctx, &kw, "version");
            let ns_opt = opt_str_arg(ctx, &kw, "namespace");
            let force_b = kw.get("force").and_then(prism_util::as_bool).unwrap_or(false);
            format!("crate::cache::global().fetch_with_options::<String, _, _>(&({key_expr}), crate::cache::CacheFetchOptions {{ expires_in: {ttl_opt}, race_condition_ttl: {race_opt}, version: {ver_opt}, namespace: {ns_opt}, force: {force_b} }}, || async move {{ Ok::<String, String>({val_expr}) }}).await.unwrap_or_default()")
        } else {
            format!("crate::cache::global().fetch::<String, _, _>(&({key_expr}), {ttl_opt}, || async move {{ Ok::<String, String>({val_expr}) }}).await.unwrap_or_default()")
        };
        return Some((code, "text"));
    }
    if name == "read" && is_cache_recv(call) {
        if !ctx.ir.has_cache() { return None; }
        let key_expr = lower_str_expr(ctx, pos.first()?)?;
        let aw = ctx.cache_await();
        let code = if let Some(vnode) = kw.get("version") {
            let ver = lower_str_expr(ctx, vnode)?;
            format!("{{ let __v = {ver}; crate::cache::global().read_versioned::<String>(&({key_expr}), Some(&__v)){aw} }}")
        } else {
            format!("crate::cache::global().read::<String>(&({key_expr})){aw}")
        };
        return Some((code, "opt_text"));
    }
    if name == "write" && is_cache_recv(call) {
        if !ctx.ir.has_cache() { return None; }
        let key_expr = lower_str_expr(ctx, pos.first()?)?;
        let val_expr = lower_str_expr(ctx, pos.get(1)?)?;
        let ttl_opt = extract_ttl_opt(&pos, &kw, 2);
        let aw = ctx.cache_await();
        let code = if kw.contains_key("version") || kw.contains_key("race_condition_ttl") || kw.contains_key("namespace") {
            let race_opt = opt_u64_arg(&kw, "race_condition_ttl");
            let ver_opt = opt_str_arg(ctx, &kw, "version");
            let ns_opt = opt_str_arg(ctx, &kw, "namespace");
            format!("let _ = crate::cache::global().write_with_options(&({key_expr}), &({val_expr}), &crate::cache::CacheFetchOptions {{ expires_in: {ttl_opt}, race_condition_ttl: {race_opt}, version: {ver_opt}, namespace: {ns_opt}, force: false }}){aw};")
        } else {
            format!("let _ = crate::cache::global().write(&({key_expr}), &({val_expr}), {ttl_opt}){aw};")
        };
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
            "crate::routes::job_store().enqueue_with_options(crate::jobs::job_queue_name({jlit}), {jlit}, &({payload}), crate::jobs::job_max_retries({jlit}), 0, crate::jobs::job_priority({jlit}), None, None, None){aw}.unwrap_or(0)"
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
        let from_str = mailer_spec.map(|m| m.from.as_str()).unwrap_or("noreply@sokuryu.local");
        let subj_expr = match kw.get("subject") {
            Some(v) => lower_str_expr(ctx, v)?,
            None => format!("String::from({})", rust_str(mail_spec.map(|m| m.subject.as_str()).unwrap_or(&mail_name))),
        };
        let body_expr = match kw.get("body").or_else(|| kw.get("text")) {
            Some(v) => lower_str_expr(ctx, v)?,
            None => match pos.get(3) {
                Some(v) => lower_str_expr(ctx, v)?,
                None => format!("String::from({})", rust_str(mail_spec.map(|m| m.body.as_str()).unwrap_or(""))),
            },
        };
        let html_expr = match kw.get("html") {
            Some(v) => lower_str_expr(ctx, v)?,
            None => format!("String::from({})", rust_str(mail_spec.and_then(|m| m.html_body.as_deref()).unwrap_or(""))),
        };
        let atts: Vec<String> = mail_spec
            .map(|m| m.attachments.iter().map(|a| format!(
                "crate::jobs::MailAttachment {{ filename: String::from({}), content_type: String::from({}), data: Vec::new() }}",
                rust_str(&a.filename), rust_str(&a.content_type),
            )).collect())
            .unwrap_or_default();
        let att_vec = if atts.is_empty() { "Vec::new()".to_string() } else { format!("vec![{}]", atts.join(", ")) };
        let msg_expr = format!(
            "crate::jobs::MailMessage {{ id: 0, mailer: String::from({}), mail: String::from({}), from: String::from({}), subject: {subj_expr}, text_body: {body_expr}, html_body: {html_expr}, payload_json: serde_json::json!({{ \"to\": {to_expr} }}).to_string(), sent_at_unix: 0, attachments: {att_vec} }}",
            rust_str(&mailer_name), rust_str(&mail_name), rust_str(from_str),
        );
        let is_later = kw.get("later").and_then(prism_util::as_bool).unwrap_or(false);
        if is_later {
            let aw = ctx.jobs_await();
            let code = format!(
                "{{ let __msg = {msg_expr}; let __payload = serde_json::to_string(&__msg).unwrap_or_default(); crate::routes::job_store().enqueue_with_options(\"mailers\", \"__sokuryu_mail_delivery\", &__payload, 3, 0, 0, None, None, None){aw}.unwrap_or(0) }}"
            );
            return Some((code, "job_id"));
        }
        let code = format!("crate::jobs::deliver_mail_async(crate::routes::mail_inbox(), {msg_expr}).await");
        return Some((code, "mail_res"));
    }
    if (name == "storage_put" && call.receiver().is_none()) || (name == "put" && is_storage_recv(call)) {
        if !ctx.ir.has_storage() { return None; }
        let key_expr = lower_str_expr(ctx, pos.first()?)?;
        let data_node = pos.get(1)?;
        let bytes_expr = if data_node.as_call_node().is_some_and(|c| matches!(c.name().as_slice(), b"upload" | b"raw_body")) {
            ctx.needs_raw_body = true;
            "raw_body.as_ref()".to_string()
        } else {
            format!("({}).as_bytes()", lower_str_expr(ctx, data_node)?)
        };
        return Some((format!("crate::storage::global().put(&({key_expr}), {bytes_expr}).await"), "storage_obj"));
    }
    if (name == "storage_get" && call.receiver().is_none()) || (name == "get" && is_storage_recv(call)) {
        if !ctx.ir.has_storage() { return None; }
        let key_expr = lower_str_expr(ctx, pos.first()?)?;
        return Some((format!("crate::storage::global().get(&({key_expr})).await"), "storage_bytes"));
    }
    if (name == "storage_delete" && call.receiver().is_none()) || (name == "delete" && is_storage_recv(call)) {
        if !ctx.ir.has_storage() { return None; }
        let key_expr = lower_str_expr(ctx, pos.first()?)?;
        return Some((format!("crate::storage::global().delete(&({key_expr})).await"), "storage_del"));
    }
    if (name == "storage_presign_upload" && call.receiver().is_none()) || (name == "presign_upload" && is_storage_recv(call)) {
        if !ctx.ir.has_storage() { return None; }
        let key_expr = lower_str_expr(ctx, pos.first()?)?;
        let ct_opt = opt_str_arg(ctx, &kw, "content_type");
        let cs_opt = opt_str_arg(ctx, &kw, "checksum_sha256");
        let sz = kw.get("byte_size").and_then(prism_util::as_i64).filter(|&n| n >= 0).unwrap_or(0) as usize;
        let exp_opt = extract_ttl_opt(&pos, &kw, 1);
        let code = format!("{{ let __ct: Option<String> = {ct_opt}; let __cs: Option<String> = {cs_opt}; crate::storage::global().presign_upload(&({key_expr}), __ct.as_deref(), {sz}, __cs.as_deref(), {exp_opt}) }}");
        return Some((code, "storage_json_created"));
    }
    if (name == "storage_presign_download" && call.receiver().is_none()) || (name == "presign_download" && is_storage_recv(call)) {
        if !ctx.ir.has_storage() { return None; }
        let key_expr = lower_str_expr(ctx, pos.first()?)?;
        let exp_opt = extract_ttl_opt(&pos, &kw, 1);
        return Some((format!("crate::storage::global().presign_download(&({key_expr}), {exp_opt})"), "storage_url"));
    }
    if (name == "storage_analyze" && call.receiver().is_none()) || (name == "analyze" && is_storage_recv(call)) {
        if !ctx.ir.has_storage() { return None; }
        let key_expr = lower_str_expr(ctx, pos.first()?)?;
        let ct_opt = opt_str_arg(ctx, &kw, "content_type");
        let code = format!("{{ let __ct: Option<String> = {ct_opt}; crate::storage::global().analyze(&({key_expr}), __ct.as_deref()).await }}");
        return Some((code, "storage_json_ok"));
    }
    if (name == "storage_analyze_later" && call.receiver().is_none()) || (name == "analyze_later" && is_storage_recv(call)) {
        if !ctx.ir.has_storage() || !ctx.ir.has_jobs() { return None; }
        let key_expr = lower_str_expr(ctx, pos.first()?)?;
        let ct_opt = opt_str_arg(ctx, &kw, "content_type");
        let aw = ctx.jobs_await();
        let code = format!("{{ let __ct: Option<String> = {ct_opt}; let __payload = serde_json::json!({{ \"key\": ({key_expr}), \"content_type\": __ct }}).to_string(); crate::routes::job_store().enqueue_with_options(\"analyzers\", \"__sokuryu_blob_analyze\", &__payload, 3, 0, 0, None, None, None){aw}.unwrap_or(0) }}");
        return Some((code, "job_id"));
    }
    if (name == "storage_metadata" && call.receiver().is_none()) || (name == "metadata" && is_storage_recv(call)) {
        if !ctx.ir.has_storage() { return None; }
        let key_expr = lower_str_expr(ctx, pos.first()?)?;
        return Some((format!("crate::storage::get_metadata(&({key_expr}))"), "storage_opt_json"));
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
                    "storage_json_created" | "storage_json_ok" => { let _ = writeln!(out, "    let {ident}: String = ({expr}).ok().and_then(|v| serde_json::to_string(&v).ok()).unwrap_or_default();"); }
                    "storage_url" => { let _ = writeln!(out, "    let {ident}: String = ({expr}).unwrap_or_default();"); }
                    "storage_opt_json" => { let _ = writeln!(out, "    let {ident}: String = ({expr}).and_then(|v| serde_json::to_string(&v).ok()).unwrap_or_default();"); }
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
            "storage_json_created" => {
                let _ = writeln!(out, "    match {expr} {{");
                let _ = writeln!(out, "        Ok(v) => IntoResponse::into_response((axum::http::StatusCode::CREATED, [(axum::http::header::CONTENT_TYPE, \"application/json\")], serde_json::to_string(&v).unwrap_or_default())),");
                let _ = writeln!(out, "        Err(e) => IntoResponse::into_response((axum::http::StatusCode::BAD_REQUEST, e)),");
                let _ = writeln!(out, "    }}");
            }
            "storage_json_ok" => {
                let _ = writeln!(out, "    match {expr} {{");
                let _ = writeln!(out, "        Ok(v) => IntoResponse::into_response((axum::http::StatusCode::OK, [(axum::http::header::CONTENT_TYPE, \"application/json\")], serde_json::to_string(&v).unwrap_or_default())),");
                let _ = writeln!(out, "        Err(e) => IntoResponse::into_response((axum::http::StatusCode::BAD_REQUEST, e)),");
                let _ = writeln!(out, "    }}");
            }
            "storage_url" => {
                let _ = writeln!(out, "    match {expr} {{");
                let _ = writeln!(out, "        Ok(u) => IntoResponse::into_response((axum::http::StatusCode::OK, u)),");
                let _ = writeln!(out, "        Err(e) => IntoResponse::into_response((axum::http::StatusCode::BAD_REQUEST, e)),");
                let _ = writeln!(out, "    }}");
            }
            "storage_opt_json" => {
                let _ = writeln!(out, "    match {expr} {{");
                let _ = writeln!(out, "        Some(v) => IntoResponse::into_response((axum::http::StatusCode::OK, [(axum::http::header::CONTENT_TYPE, \"application/json\")], serde_json::to_string(&v).unwrap_or_default())),");
                let _ = writeln!(out, "        None => IntoResponse::into_response(axum::http::StatusCode::NOT_FOUND),");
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

/// Emit a full handler for routes that enqueue ActiveJobs or run inline `later` blocks.
fn try_emit_jobs_handler(ir: &AxumIr, hname: &str, route: &RouteSpec) -> Option<String> {
    let wrapped = format!("__r2r_route {}", route.body_source);
    let parsed = ruby_prism::parse(wrapped.as_bytes());
    if parsed.errors().next().is_some() {
        return None;
    }
    let call = parsed.node().as_program_node()?.statements().body().iter().next()?.as_call_node()?;
    let stmts: Vec<ruby_prism::Node<'_>> = call.block()?.as_block_node()?.body()?.as_statements_node()?.body().iter().collect();
    let last = stmts.len().checked_sub(1)?;
    let pspec = route.params.as_deref().and_then(|p| ir.find_params(p));
    let mut ctx = SqlLowerCtx {
        ir,
        route: Some(route), pspec,
        path_params: route.path_params(),
        uses_db: false,
        used_path_params: BTreeSet::new(),
        uses_query_params: false,
        uses_form_params: false,
        uses_json_params: false,
        uses_headers: false,
        uses_session: false,
        session_dirty: false,
        uses_flash: false,
        uses_bag: false,
        in_tx: false,
        in_role_value_block: false, in_model_method: false,
    };
    let mut ec = crate::emit::jobs_dispatch::EmitCtx::route(ir);
    let mut env = BTreeMap::new();
    let mut body = String::new();
    for stmt in &stmts[..last] {
        body.push_str(&crate::emit::jobs_dispatch::lower_stmt(&mut ec, stmt, &mut env, &mut ctx, 4)?);
        body.push('\n');
    }
    body.push_str(&jobs_route_tail(&mut ec, &stmts[last], &mut env, &mut ctx, 4)?);
    if ec.uses_db {
        ctx.uses_db = true;
    }
    assemble_handler(hname, &ctx, &body)
}

fn jobs_route_tail(
    ec: &mut crate::emit::jobs_dispatch::EmitCtx<'_>,
    stmt: &ruby_prism::Node<'_>,
    env: &mut BTreeMap<String, VarType>,
    ctx: &mut SqlLowerCtx<'_>,
    indent: usize,
) -> Option<String> {
    let pad = " ".repeat(indent);
    let call = stmt.as_call_node()?;
    if let Some(job) = crate::emit::jobs_dispatch::active_job(&call) {
        let code = crate::emit::jobs_dispatch::enqueue_code(ec, &job, env, ctx)?;
        return Some(format!("{pad}let __job_id = {code};\n{pad}IntoResponse::into_response((axum::http::StatusCode::ACCEPTED, [(axum::http::header::CONTENT_TYPE, \"application/json\")], serde_json::json!({{ \"job_id\": __job_id }}).to_string()))"));
    }
    lower_web_response(ctx, &call, env, indent)
}
