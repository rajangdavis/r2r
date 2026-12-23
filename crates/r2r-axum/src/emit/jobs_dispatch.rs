//! ActiveJob enqueue forms, inline `later do ... end` lowering, and real job dispatch.

use crate::emit::body::{rust_str, safe_local_ident, split_call_args};
use crate::emit::body_sql_expr::{coerce_to_scalar, lower_expr, SqlLowerCtx, VarType};
use crate::emit::body_sql_web::{lower_cond_expr, lower_string_expr};
use crate::emit::jobs_mail_dispatch::{
    emit_mail_handler_arm, emit_sokuryu_worker_loop, enqueue_with_opts_code, json_value_code,
    mail_delivery_expr, sokuryu_batch_expr,
};
use crate::ir::AxumIr;
use r2r_core::prism_util;
use r2r_core::types::ScalarType;
use r2r_jobs::{JobSpec, JobsBackend};
use r2r_sql::QueryArgSpec;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

/// One ActiveJob enqueue recovered from a `perform_later` call form.
pub(crate) struct ActiveJob<'a> {
    name: String,
    delay: Option<ruby_prism::Node<'a>>,
    args: Vec<(String, ruby_prism::Node<'a>)>,
}

/// Statement context shared by route bodies, `later` blocks, and job bodies.
pub(crate) struct EmitCtx<'a> {
    pub(crate) ir: &'a AxumIr,
    pub(crate) db: &'a str,
    pub(crate) result_mode: bool,
    pub(crate) uses_db: bool,
}

impl<'a> EmitCtx<'a> {
    pub(crate) fn result(ir: &'a AxumIr, db: &'a str) -> Self { Self { ir, db, result_mode: true, uses_db: false } }
    pub(crate) fn route(ir: &'a AxumIr) -> Self { Self { ir, db: "db", result_mode: false, uses_db: false } }
    pub(crate) fn jobs_await(&self) -> &'static str {
        if matches!(self.ir.jobs.backend, JobsBackend::Mysql | JobsBackend::Postgres) { ".await" } else { "" }
    }
    fn cache_await(&self) -> &'static str {
        let backend = self.ir.t6.cache.as_ref().map(|c| c.backend);
        if matches!(backend, Some(crate::ir_t6::CacheBackend::Mysql) | Some(crate::ir_t6::CacheBackend::Postgres)) { ".await" } else { "" }
    }
}

/// True when a route body contains an inline `later do ... end` block or an ActiveJob enqueue.
pub(crate) fn body_uses_jobs_forms(source: &str) -> bool {
    source.contains("later do")
        || source.contains("later {")
        || source.contains("perform_later")
        || source.contains("deliver_later")
        || source.contains("deliver_now")
        || source.contains("SokuryuBatch")
        || source.contains("SokuryuJob")
}

/// True when any call inside `node` goes through the `db` receiver.
fn reads_db_call(node: &ruby_prism::Node<'_>) -> bool {
    struct Finder(bool);
    impl<'pr> ruby_prism::Visit<'pr> for Finder {
        fn visit_call_node(&mut self, node: &ruby_prism::CallNode<'pr>) {
            if let Some(recv) = node.receiver().and_then(|r| r.as_call_node()) {
                if recv.receiver().is_none() && recv.arguments().is_none() && recv.name().as_slice() == b"db" {
                    self.0 = true;
                    return;
                }
            }
            ruby_prism::visit_call_node(self, node);
        }
    }
    let mut finder = Finder(false);
    ruby_prism::Visit::visit(&mut finder, node);
    finder.0
}

fn constant_name(node: &ruby_prism::Node<'_>) -> Option<String> {
    let constant = node.as_constant_read_node()?;
    Some(String::from_utf8_lossy(constant.name().as_slice()).into_owned())
}

fn setter_delay<'a>(setter: &ruby_prism::CallNode<'a>) -> Option<ruby_prism::Node<'a>> {
    for arg in setter.arguments()?.arguments().iter() {
        let Some(hash) = arg.as_keyword_hash_node() else { continue };
        for elem in hash.elements().iter() {
            let assoc = elem.as_assoc_node()?;
            if prism_util::as_symbol_or_string(&assoc.key())? == "wait" {
                return Some(assoc.value());
            }
        }
    }
    None
}

/// Recover an `ActiveJob` enqueue from any of the four Rails enqueue call forms.
pub(crate) fn active_job<'a>(call: &ruby_prism::CallNode<'a>) -> Option<ActiveJob<'a>> {
    let name = std::str::from_utf8(call.name().as_slice()).ok()?;
    let (pos, kw) = split_call_args(call)?;
    let mut delay = None;
    let mut positional: Vec<ruby_prism::Node<'a>> = pos;
    let job_name = match name {
        "perform_later_in" if positional.len() >= 2 => {
            delay = Some(positional.remove(0));
            let name_node = positional.remove(0);
            prism_util::as_symbol_or_string(&name_node)?
        }
        "perform_later" => match positional.first().and_then(prism_util::as_symbol_or_string) {
            Some(sym) => {
                positional.remove(0);
                sym
            }
            None => {
                let receiver = call.receiver()?;
                if let Some(constant) = constant_name(&receiver) {
                    constant
                } else {
                    let setter = receiver.as_call_node()?;
                    if setter.name().as_slice() != b"set" {
                        return None;
                    }
                    delay = setter_delay(&setter);
                    constant_name(&setter.receiver()?)?
                }
            }
        },
        _ => return None,
    };
    let mut args: Vec<(String, ruby_prism::Node<'a>)> = kw.into_iter().collect();
    if args.is_empty() {
        if let Some(hash) = positional.first().and_then(|node| node.as_hash_node()) {
            for elem in hash.elements().iter() {
                let assoc = elem.as_assoc_node()?;
                args.push((prism_util::as_symbol_or_string(&assoc.key())?, assoc.value()));
            }
        }
    }
    Some(ActiveJob { name: job_name, delay, args })
}

pub(crate) fn enqueue_code(ec: &EmitCtx<'_>, job: &ActiveJob<'_>, env: &BTreeMap<String, VarType>, ctx: &mut SqlLowerCtx<'_>) -> Option<String> {
    enqueue_with_opts_code(ec, &job.name, job.delay.as_ref(), &job.args, env, ctx)
}

fn enqueue_job_value(ec: &EmitCtx<'_>, call: &ruby_prism::CallNode<'_>, env: &BTreeMap<String, VarType>, ctx: &mut SqlLowerCtx<'_>) -> Option<String> {
    if call.receiver().is_some() || call.name().as_slice() != b"enqueue_job" {
        return None;
    }
    let (pos, kw) = split_call_args(call)?;
    let job_name = prism_util::as_symbol_or_string(pos.first()?)?;
    if let Some(node) = pos.get(1) {
        if node.as_hash_node().is_none() {
            let payload = lower_string_expr(ctx, node, env)?;
            let literal = rust_str(&job_name);
            let aw = ec.jobs_await();
            return Some(format!(
                "crate::routes::job_store().enqueue_with_options(crate::jobs::job_queue_name({literal}), {literal}, &({payload}), crate::jobs::job_max_retries({literal}), 0i64, crate::jobs::job_priority({literal}), None, None, None){aw}.unwrap_or(0)"
            ));
        }
    }
    let kw_vec: Vec<(String, ruby_prism::Node<'_>)> = kw.into_iter().collect();
    enqueue_with_opts_code(ec, &job_name, None, &kw_vec, env, ctx)
}

fn pascal_case(value: &str) -> String {
    value.split('_').filter(|p| !p.is_empty()).map(|p| { let mut c = p.chars(); c.next().map(|f| f.to_ascii_uppercase().to_string() + c.as_str()).unwrap_or_default() }).collect()
}

fn db_params(
    ctx: &mut SqlLowerCtx<'_>,
    fn_name: &str,
    expected: &[QueryArgSpec],
    pos: &[ruby_prism::Node<'_>],
    kw: &BTreeMap<String, ruby_prism::Node<'_>>,
    env: &BTreeMap<String, VarType>,
) -> Option<String> {
    if expected.is_empty() {
        return (pos.is_empty() && kw.is_empty()).then(String::new);
    }
    let mut inits = Vec::new();
    for (idx, arg) in expected.iter().enumerate() {
        let node = kw.get(&arg.name).or_else(|| pos.get(idx))?;
        let code = if arg.ty == ScalarType::String {
            lower_string_expr(ctx, node, env)?
        } else {
            coerce_to_scalar(&lower_expr(ctx, node, env)?, arg.ty)
        };
        inits.push(format!("{}: {code}", arg.name));
    }
    Some(format!(", &crate::db::{}Params {{ {} }}", pascal_case(fn_name), inits.join(", ")))
}

pub(crate) fn db_call(ec: &mut EmitCtx<'_>, call: &ruby_prism::CallNode<'_>, env: &BTreeMap<String, VarType>, ctx: &mut SqlLowerCtx<'_>) -> Option<(String, VarType)> {
    let receiver = call.receiver()?.as_call_node()?;
    if receiver.receiver().is_some() || receiver.arguments().is_some() || receiver.name().as_slice() != b"db" {
        return None;
    }
    if ec.ir.sql.database.is_none() || call.block().is_some() {
        return None;
    }
    let fn_name = std::str::from_utf8(call.name().as_slice()).ok()?.to_string();
    let (pos, kw) = split_call_args(call)?;
    let (params, ty) = if let Some(query) = ec.ir.sql.queries.iter().find(|q| q.name == fn_name) {
        (db_params(ctx, &fn_name, &query.args, &pos, &kw, env)?, VarType::from_query_return(&query.returns))
    } else {
        let execute = ec.ir.sql.executes.iter().find(|e| e.name == fn_name)?;
        (db_params(ctx, &fn_name, &execute.args, &pos, &kw, env)?, VarType::U64)
    };
    ec.uses_db = true;
    let db = ec.db;
    Some(if ec.result_mode {
        (format!("crate::db::{fn_name}(&{db}{params}).await.map_err(|e| e.to_string())?"), ty)
    } else {
        (format!("match crate::db::{fn_name}(&{db}{params}).await {{ Ok(v) => v, Err(e) => return (axum::http::StatusCode::INTERNAL_SERVER_ERROR, axum::Json(serde_json::json!({{ \"error\": e }}))).into_response() }}"), ty)
    })
}

fn lower_stream(ctx: &mut SqlLowerCtx<'_>, pos: &[ruby_prism::Node<'_>], env: &BTreeMap<String, VarType>) -> Option<String> {
    if pos.len() == 1 {
        return lower_string_expr(ctx, &pos[0], env);
    }
    let mut parts = Vec::new();
    for node in pos {
        parts.push(lower_string_expr(ctx, node, env)?);
    }
    Some(format!("[{}].join(\":\")", parts.join(", ")))
}

fn lower_cable_stmt(ec: &EmitCtx<'_>, call: &ruby_prism::CallNode<'_>, env: &BTreeMap<String, VarType>, ctx: &mut SqlLowerCtx<'_>, indent: usize) -> Option<String> {
    if call.receiver().is_some() || call.block().is_some() || !ec.ir.has_cable() {
        return None;
    }
    let name = std::str::from_utf8(call.name().as_slice()).ok()?;
    let (pos, kw) = split_call_args(call)?;
    let pad = " ".repeat(indent);
    if name == "broadcast" && pos.len() == 2 {
        let stream = lower_string_expr(ctx, &pos[0], env)?;
        let payload = json_value_code(ctx, &pos[1], env)?;
        return Some(format!("{pad}crate::cable::broadcast(&({stream}), ({payload}).to_string());"));
    }
    let action = name.strip_prefix("broadcast_")?.strip_suffix("_to")?;
    if !matches!(action, "append" | "prepend" | "replace" | "update" | "remove") || pos.is_empty() {
        return None;
    }
    let stream = lower_stream(ctx, &pos, env)?;
    let target = kw.get("target").and_then(|node| lower_string_expr(ctx, node, env))?;
    let html = match kw.get("html") {
        Some(node) => lower_string_expr(ctx, node, env)?,
        None => "String::new()".to_string(),
    };
    let maintain = kw.get("maintain_scroll").and_then(prism_util::as_bool).unwrap_or(false);
    Some(format!("{pad}crate::cable::broadcast_turbo(&({stream}), {}, &({target}), &({html}), {maintain});", rust_str(action)))
}

fn lower_mail_stmt(ec: &EmitCtx<'_>, call: &ruby_prism::CallNode<'_>, env: &BTreeMap<String, VarType>, ctx: &mut SqlLowerCtx<'_>, indent: usize) -> Option<String> {
    let (expr, _) = mail_delivery_expr(ec, call, env, ctx)?;
    let pad = " ".repeat(indent);
    Some(format!("{pad}let _ = {expr};"))
}

fn duration_or_i64_secs(node: &ruby_prism::Node<'_>) -> Option<i64> {
    if let Some(n) = prism_util::as_i64(node) {
        return Some(n);
    }
    r2r_core::parse_duration_node(node).ok().flatten().and_then(|d| d.secs_exact())
}

fn lower_cache_stmt(ec: &EmitCtx<'_>, call: &ruby_prism::CallNode<'_>, env: &BTreeMap<String, VarType>, ctx: &mut SqlLowerCtx<'_>, indent: usize) -> Option<String> {
    if !ec.ir.has_cache() {
        return None;
    }
    let receiver = call.receiver()?.as_call_node()?;
    if receiver.receiver().is_some() || receiver.arguments().is_some() || receiver.name().as_slice() != b"cache" {
        return None;
    }
    let name = std::str::from_utf8(call.name().as_slice()).ok()?;
    let (pos, kw) = split_call_args(call)?;
    let pad = " ".repeat(indent);
    let aw = ec.cache_await();
    if name == "write" {
        let key = lower_string_expr(ctx, pos.first()?, env)?;
        let value = lower_string_expr(ctx, pos.get(1)?, env)?;
        let ttl = kw
            .get("ttl")
            .or_else(|| kw.get("expires_in"))
            .and_then(duration_or_i64_secs)
            .filter(|&ttl| ttl > 0)
            .map(|ttl| format!("Some({ttl}u64)"))
            .unwrap_or_else(|| "None".to_string());
        return Some(format!("{pad}let _ = crate::cache::global().write(&({key}), &({value}), {ttl}){aw};"));
    }
    if name == "delete" {
        let key = lower_string_expr(ctx, pos.first()?, env)?;
        return Some(format!("{pad}let _ = crate::cache::global().delete(&({key})){aw};"));
    }
    None
}
pub(crate) fn value_code(ec: &mut EmitCtx<'_>, node: &ruby_prism::Node<'_>, env: &BTreeMap<String, VarType>, ctx: &mut SqlLowerCtx<'_>) -> Option<(String, VarType)> {
    if let Some(call) = node.as_call_node() {
        if let Some(job) = active_job(&call) {
            return Some((enqueue_code(ec, &job, env, ctx)?, VarType::U64));
        }
        if let Some(code) = enqueue_job_value(ec, &call, env, ctx) {
            return Some((code, VarType::U64));
        }
        if let Some((code, is_later)) = mail_delivery_expr(ec, &call, env, ctx) {
            let ty = if is_later { VarType::U64 } else { VarType::Nil };
            return Some((code, ty));
        }
        if let Some(code) = sokuryu_batch_expr(ec, &call, env, ctx) {
            return Some((code, VarType::U64));
        }
        if let Some(result) = db_call(ec, &call, env, ctx) {
            return Some(result);
        }
    }
    if reads_db_call(node) {
        return None;
    }
    let expr = lower_expr(ctx, node, env)?;
    Some((expr.code, expr.ty))
}

pub(crate) fn block_stmts<'a>(stmts: &Option<ruby_prism::StatementsNode<'a>>) -> Vec<ruby_prism::Node<'a>> {
    stmts.as_ref().map(|node| node.body().iter().collect()).unwrap_or_default()
}

pub(crate) fn lower_stmts(ec: &mut EmitCtx<'_>, stmts: &[ruby_prism::Node<'_>], env: &mut BTreeMap<String, VarType>, ctx: &mut SqlLowerCtx<'_>, indent: usize) -> Option<String> {
    let mut out = String::new();
    for stmt in stmts {
        out.push_str(&lower_stmt(ec, stmt, env, ctx, indent)?);
        out.push('\n');
    }
    Some(out)
}

fn lower_if_stmt(ec: &mut EmitCtx<'_>, if_node: &ruby_prism::IfNode<'_>, env: &mut BTreeMap<String, VarType>, ctx: &mut SqlLowerCtx<'_>, indent: usize) -> Option<String> {
    let pad = " ".repeat(indent);
    let cond = lower_cond_expr(ctx, &if_node.predicate(), env)?;
    let mut then_env = env.clone();
    let then_code = lower_stmts(ec, &block_stmts(&if_node.statements()), &mut then_env, ctx, indent + 4)?;
    let mut out = format!("{pad}if {} {{\n{then_code}{pad}}}", cond.code);
    if let Some(sub) = if_node.subsequent() {
        if let Some(elsif_node) = sub.as_if_node() {
            let elsif_code = lower_if_stmt(ec, &elsif_node, env, ctx, indent)?;
            let _ = write!(out, " else {}", elsif_code.trim_start());
        } else if let Some(else_node) = sub.as_else_node() {
            let mut else_env = env.clone();
            let else_code = lower_stmts(ec, &block_stmts(&else_node.statements()), &mut else_env, ctx, indent + 4)?;
            let _ = write!(out, " else {{\n{else_code}{pad}}}");
        } else {
            return None;
        }
    }
    Some(out)
}

pub(crate) fn lower_stmt(ec: &mut EmitCtx<'_>, stmt: &ruby_prism::Node<'_>, env: &mut BTreeMap<String, VarType>, ctx: &mut SqlLowerCtx<'_>, indent: usize) -> Option<String> {
    let pad = " ".repeat(indent);
    if let Some(lvar) = stmt.as_local_variable_write_node() {
        let name = std::str::from_utf8(lvar.name().as_slice()).ok()?.to_string();
        let ident = safe_local_ident(&name);
        let value = lvar.value();
        let (code, ty) = value_code(ec, &value, env, ctx)?;
        let owned = matches!(ty, VarType::Scalar(ScalarType::String));
        env.insert(name, ty);
        let code = if owned { format!("({code}).to_string()") } else { code };
        return Some(format!("{pad}let {ident} = {code};"));
    }
    if let Some(if_node) = stmt.as_if_node() {
        return lower_if_stmt(ec, &if_node, env, ctx, indent);
    }
    if let Some(unless_node) = stmt.as_unless_node() {
        let cond = lower_cond_expr(ctx, &unless_node.predicate(), env)?;
        let mut inner = env.clone();
        let code = lower_stmts(ec, &block_stmts(&unless_node.statements()), &mut inner, ctx, indent + 4)?;
        return Some(format!("{pad}if !({}) {{\n{code}{pad}}}", cond.code));
    }
    let call = stmt.as_call_node()?;
    let name = std::str::from_utf8(call.name().as_slice()).ok()?.to_string();
    if name == "raise" || name == "fail" {
        if !ec.result_mode {
            return None;
        }
        let (pos, _) = split_call_args(&call)?;
        let message = match pos.first() {
            Some(node) => lower_string_expr(ctx, node, env)?,
            None => "String::from(\"job failed\")".to_string(),
        };
        return Some(format!("{pad}return Err({message});"));
    }
    if name == "later" {
        return lower_later(ec, &call, env, ctx, indent);
    }
    if ec.result_mode && name == "step" && call.block().is_some() {
        let (pos, _) = split_call_args(&call)?;
        let step_name = prism_util::as_symbol_or_string(pos.first()?)?;
        let block = call.block()?.as_block_node()?;
        let body = block.body()?.as_statements_node()?;
        let stmts: Vec<ruby_prism::Node<'_>> = body.body().iter().collect();
        let mut inner = env.clone();
        let inner_code = lower_stmts(ec, &stmts, &mut inner, ctx, indent + 8)?;
        return Some(format!(
            "{pad}crate::jobs::run_step(&crate::routes::job_store(), env.id, {}, || -> Result<(), String> {{\n{inner_code}{pad}    Ok(())\n{pad}}})?;",
            rust_str(&step_name),
        ));
    }
    if let Some(code) = lower_cable_stmt(ec, &call, env, ctx, indent) {
        return Some(code);
    }
    if let Some(code) = lower_mail_stmt(ec, &call, env, ctx, indent) {
        return Some(code);
    }
    if let Some(code) = lower_cache_stmt(ec, &call, env, ctx, indent) {
        return Some(code);
    }
    let (code, _) = value_code(ec, stmt, env, ctx)?;
    Some(format!("{pad}let _ = {code};"))
}

fn captured_locals(stmts: &[ruby_prism::Node<'_>], env: &BTreeMap<String, VarType>) -> Vec<String> {
    struct Reads(BTreeSet<String>);
    impl<'pr> ruby_prism::Visit<'pr> for Reads {
        fn visit_local_variable_read_node(&mut self, node: &ruby_prism::LocalVariableReadNode<'pr>) {
            if let Ok(name) = std::str::from_utf8(node.name().as_slice()) {
                self.0.insert(name.to_string());
            }
        }
    }
    let mut reads = Reads(BTreeSet::new());
    for stmt in stmts {
        ruby_prism::Visit::visit(&mut reads, stmt);
    }
    reads.0.into_iter().filter(|name| env.contains_key(name)).collect()
}

fn lower_later(ec: &mut EmitCtx<'_>, call: &ruby_prism::CallNode<'_>, env: &mut BTreeMap<String, VarType>, ctx: &mut SqlLowerCtx<'_>, indent: usize) -> Option<String> {
    if ec.result_mode || call.receiver().is_some() {
        return None;
    }
    let block = call.block()?.as_block_node()?;
    let stmts: Vec<ruby_prism::Node<'_>> = block.body().and_then(|body| body.as_statements_node()).map(|s| s.body().iter().collect())?;
    if stmts.is_empty() {
        return None;
    }
    let pad = " ".repeat(indent);
    let mut inner_ec = EmitCtx::result(ec.ir, "db");
    let mut inner_env = env.clone();
    let mut inner = String::new();
    for stmt in &stmts {
        inner.push_str(&lower_stmt(&mut inner_ec, stmt, &mut inner_env, ctx, indent + 12)?);
        inner.push('\n');
    }
    if inner_ec.uses_db {
        ec.uses_db = true;
    }
    let mut prelude = String::new();
    if inner_ec.uses_db {
        let _ = writeln!(prelude, "{pad}    let db = std::sync::Arc::clone(&db);");
    }
    for name in captured_locals(&stmts, env) {
        let ident = safe_local_ident(&name);
        let _ = writeln!(prelude, "{pad}    let {ident} = {ident}.clone();");
    }
    Some(format!("{pad}{{\n{prelude}{pad}    ::tokio::spawn(async move {{\n{pad}        let __res: Result<(), String> = async {{\n{inner}{pad}            Ok(())\n{pad}        }}.await;\n{pad}        if let Err(__err) = __res {{\n{pad}            let _ = __err;\n{pad}        }}\n{pad}    }});\n{pad}}}"))
}
fn lower_job_body(ir: &AxumIr, job: &JobSpec) -> Option<(String, BTreeSet<String>)> {
    let body = job.body_source.as_deref()?;
    let mut prelude = String::new();
    for name in &job.body_params {
        prelude.push_str(name);
        prelude.push_str(" = nil\n");
    }
    let wrapped = format!("{prelude}{body}");
    let parsed = ruby_prism::parse(wrapped.as_bytes());
    if parsed.errors().next().is_some() {
        return None;
    }
    let stmts: Vec<ruby_prism::Node<'_>> = parsed.node().as_program_node()?.statements().body().iter().skip(job.body_params.len()).collect();
    if stmts.is_empty() {
        return None;
    }
    let mut env: BTreeMap<String, VarType> = BTreeMap::new();
    for (idx, name) in job.body_params.iter().enumerate() {
        let ty = job.args.iter().find(|a| &a.name == name).or_else(|| job.args.get(idx)).map(|a| a.ty)?;
        env.insert(name.clone(), VarType::Scalar(ty));
    }
    let mut ctx = SqlLowerCtx {
        ir,
        route: None, pspec: None,
        path_params: Vec::new(),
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
    let mut ec = EmitCtx::result(ir, "self.db");
    let code = lower_stmts(&mut ec, &stmts, &mut env, &mut ctx, 12)?;
    let mut reads = BTreeSet::new();
    for stmt in &stmts {
        let mut visit = ReadNames(&mut reads);
        ruby_prism::Visit::visit(&mut visit, stmt);
    }
    Some((code, reads))
}

struct ReadNames<'a>(&'a mut BTreeSet<String>);

impl<'pr> ruby_prism::Visit<'pr> for ReadNames<'_> {
    fn visit_local_variable_read_node(&mut self, node: &ruby_prism::LocalVariableReadNode<'pr>) {
        if let Ok(name) = std::str::from_utf8(node.name().as_slice()) {
            self.0.insert(name.to_string());
        }
    }
}

fn emit_job_arm(ir: &AxumIr, job: &JobSpec) -> String {
    let mut arm = format!("                {} => {{\n", rust_str(&job.name));
    if job.body_source.is_none() {
        arm.push_str("                    Ok(())\n                }\n");
        return arm;
    }
    let Some((code, reads)) = lower_job_body(ir, job) else {
        arm.push_str("                    Err(String::from(\"job body uses a construct this build cannot lower\"))\n                }\n");
        return arm;
    };
    if job.body_params.is_empty() {
        let _ = writeln!(arm, "                    let _ = job_payload::<crate::jobs::JobArgs{}>(env)?;", job.name);
    } else {
        let _ = writeln!(arm, "                    let __args: crate::jobs::JobArgs{} = job_payload(env)?;", job.name);
    }
    for name in &job.body_params {
        let ty = job.args.iter().find(|a| &a.name == name).map(|a| a.ty);
        let ident = safe_local_ident(name);
        let binding = if reads.contains(name) { ident } else { format!("_{ident}") };
        let _ = match ty {
            Some(ScalarType::String) => writeln!(arm, "                    let {binding} = __args.{name}.clone();"),
            _ => writeln!(arm, "                    let {binding} = __args.{name};"),
        };
    }
    arm.push_str(&code);
    arm.push_str("                    Ok(())\n                }\n");
    arm
}

/// Emit `src/job_handlers.rs` with the real `AppJobHandler` dispatcher.
pub(crate) fn emit_job_handlers_rs(ir: &AxumIr) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "//! Generated job dispatch for `{}`.", ir.name);
    out.push_str("#[derive(Clone)]\n");
    if ir.sql.database.is_some() {
        out.push_str("pub struct AppJobHandler {\n    #[allow(dead_code)]\n    pub db: std::sync::Arc<crate::db::DbHandle>,\n}\n\n");
        out.push_str("impl AppJobHandler {\n    pub fn new(db: std::sync::Arc<crate::db::DbHandle>) -> Self {\n        Self { db }\n    }\n}\n\n");
    } else {
        out.push_str("pub struct AppJobHandler;\n\nimpl AppJobHandler {\n    pub fn new() -> Self {\n        Self\n    }\n}\n\n");
    }
    out.push_str("#[allow(dead_code)]\nfn job_payload<T: serde::de::DeserializeOwned>(env: &crate::jobs::JobEnvelope) -> Result<T, String> {\n    serde_json::from_str(&env.payload_json).map_err(|e| format!(\"invalid job payload for {}: {e}\", env.job_name))\n}\n\n");
    out.push_str("impl crate::jobs::AsyncJobHandler for AppJobHandler {\n    fn handle<'a>(&'a self, env: &'a crate::jobs::JobEnvelope) -> crate::jobs::BoxJobFuture<'a> {\n        Box::pin(async move {\n            match env.job_name.as_str() {\n");
    for job in &ir.jobs.jobs {
        out.push_str(&emit_job_arm(ir, job));
    }
    out.push_str(&emit_mail_handler_arm(ir));
    out.push_str("                other => Err(format!(\"unknown job `{other}`\")),\n            }\n        })\n    }\n}\n\n");
    out.push_str(&emit_sokuryu_worker_loop(ir));
    out
}
