//! Full Rails 8.1 callback dispatcher (`PostCommit`, `PostRollback`, in-tx DB callbacks) and tracked persistence.

use crate::emit::body::{rust_str, split_call_args};
use crate::emit::body_model_dirty::dirty_const_name;
use crate::emit::model_behavior::{method_fn_name, method_param_types};
use crate::ir::AxumIr;
use crate::reader::model::{to_pascal, to_snake};
use crate::reader::model_ext::constant_path_name;
use r2r_core::prism_util;
use r2r_core::types::ScalarType;
use r2r_sql::{
    callback_matches_event, extract_dirty_signal_column, model_primary_key, model_table,
    rust_field_ident, table_to_record_fields, CallbackEvent, CallbackKind, CallbackSpec,
    ModelMethodSpec, ModelSpec, QueryArgSpec, RecordFieldSpec, SqlAdapter, SqlIr,
};
use std::fmt::Write as _;

/// Return true when any route body invokes tracked dirty persistence helpers.
pub(crate) fn ir_uses_tracked_persistence(ir: &AxumIr) -> bool {
    let hits = |src: &str| {
        src.contains(".track") || src.contains(".save") || src.contains(".update(")
            || src.contains(".update!(") || src.contains(".destroy")
    };
    ir.routes.iter().any(|r| hits(&r.body_source))
        || ir.not_found.as_ref().is_some_and(|nf| hits(&nf.body_source))
}

struct DbCallScanner<'a> { sql: &'a SqlIr, uses_db: bool }
impl<'pr> ruby_prism::Visit<'pr> for DbCallScanner<'_> {
    fn visit_call_node(&mut self, node: &ruby_prism::CallNode<'pr>) {
        if self.uses_db { return; }
        let name = std::str::from_utf8(node.name().as_slice()).unwrap_or("");
        if let Some(recv) = node.receiver() {
            if recv.as_call_node().is_some_and(|c| c.receiver().is_none() && c.name().as_slice() == b"db" && c.arguments().is_none())
                || constant_path_name(&recv).is_some_and(|cn| self.sql.models.iter().any(|m| m.name == cn))
            { self.uses_db = true; return; }
        } else if name == "exists?" || self.sql.queries.iter().any(|q| q.name == name) || self.sql.executes.iter().any(|e| e.name == name) {
            self.uses_db = true; return;
        }
        ruby_prism::visit_call_node(self, node);
    }
}

/// Return true if a Ruby method body calls any DB query, execute, or model chain.
pub(crate) fn method_uses_db(ir: &AxumIr, body_source: &str) -> bool {
    let parsed = ruby_prism::parse(body_source.as_bytes());
    if parsed.errors().next().is_some() { return false; }
    let mut scanner = DbCallScanner { sql: &ir.sql, uses_db: false };
    ruby_prism::Visit::visit(&mut scanner, &parsed.node());
    scanner.uses_db
}

fn method_referenced_by_callbacks(model: &ModelSpec, name: &str) -> bool {
    model.callbacks.iter().any(|cb| {
        cb.target_name.as_deref() == Some(name) || cb.if_cond.as_deref() == Some(name) || cb.unless_cond.as_deref() == Some(name)
    })
}

/// Return true when `method` is a zero-arg instance callback/predicate `def` handled outside `emit_model_method`.
pub(crate) fn should_skip_callback_def(ir: &AxumIr, model: &ModelSpec, method: &ModelMethodSpec) -> bool {
    if method.is_class || !method.params.is_empty() || !method_referenced_by_callbacks(model, &method.name) { return false; }
    !method_uses_db(ir, &method.body_source) || lower_def_db_calls(ir, method, "conn", true, SqlAdapter::Sqlite).is_some()
}

/// Return true when `cb` should be dispatched as a DB-backed callback in `model_methods.rs`.
pub(crate) fn is_db_callback(ir: &AxumIr, model: &ModelSpec, cb: &CallbackSpec) -> bool {
    if cb.body_source.is_some() || cb.kind.is_validation() || cb.kind.is_around() { return false; }
    let Some(target) = cb.target_name.as_deref() else { return false };
    !model.methods.iter().any(|m| !m.is_class && m.params.is_empty() && m.name == target && !method_uses_db(ir, &m.body_source))
}

pub(crate) fn post_commit_variant(model_idx: usize, cb_idx: usize) -> String { format!("Cb{model_idx}{cb_idx}") }
pub(crate) fn post_rollback_variant(model_idx: usize, cb_idx: usize) -> String { format!("Rb{model_idx}{cb_idx}") }
pub(crate) fn in_tx_cb_fn_name(model: &ModelSpec, cb_idx: usize) -> String { format!("run_in_tx_cb_{}_{cb_idx}", to_snake(&model.rust_name())) }
fn cb_pc_fn(model: &ModelSpec, ci: usize) -> String { format!("cb_{}_{ci}", to_snake(&model.rust_name())) }
fn cb_pr_fn(model: &ModelSpec, ci: usize) -> String { format!("rb_{}_{ci}", to_snake(&model.rust_name())) }

/// Return true when a static `update_all` write bitmask proves `cb` can never fire.
pub(crate) fn callback_pruned_by_write_mask(cb: &CallbackSpec, fields: &[RecordFieldSpec], write_mask: u64) -> bool {
    let col_bit = |cond: &str| -> Option<u64> {
        let col = extract_dirty_signal_column(cond)?;
        let idx = fields.iter().position(|f| f.name == col)?;
        (idx < 64).then_some(1u64 << idx)
    };
    if cb.if_cond.as_deref().and_then(col_bit).is_some_and(|b| (write_mask & b) == 0) { return true; }
    if cb.unless_cond.as_deref().and_then(col_bit).is_some_and(|b| (write_mask & b) != 0) { return true; }
    false
}

fn dirty_signal_guard_expr(cb: &CallbackSpec, model: &ModelSpec, sql: &SqlIr, mask_var: &str) -> Option<String> {
    let fields = table_to_record_fields(model_table(model, sql.schema.as_ref())?);
    let has_col = |c: &str| fields.iter().enumerate().any(|(i, f)| i < 64 && f.name == c);
    let mut parts = Vec::new();
    if let Some(col) = cb.if_cond.as_deref().and_then(extract_dirty_signal_column).filter(|c| has_col(c)) {
        parts.push(format!("({mask_var} & crate::db::{}::{}) != 0", model.rust_name(), dirty_const_name(col)));
    }
    if let Some(col) = cb.unless_cond.as_deref().and_then(extract_dirty_signal_column).filter(|c| has_col(c)) {
        parts.push(format!("({mask_var} & crate::db::{}::{}) == 0", model.rust_name(), dirty_const_name(col)));
    }
    (!parts.is_empty()).then(|| parts.join(" && "))
}

fn id_arg(arg: &QueryArgSpec, id: &str) -> String {
    match arg.ty {
        ScalarType::String => format!("{id}.unwrap_or(0).to_string()"),
        ScalarType::Bool => format!("{id}.unwrap_or(0) != 0"),
        other => format!("{id}.unwrap_or(0) as {}", other.as_rust()),
    }
}

fn lower_cb_literal_or_id(node: &ruby_prism::Node<'_>, arg: &QueryArgSpec) -> Option<String> {
    let is_id = node.as_local_variable_read_node().is_some_and(|lv| lv.name().as_slice() == b"id")
        || node.as_call_node().is_some_and(|c| c.receiver().is_none() && c.arguments().is_none() && c.name().as_slice() == b"id");
    if is_id { return Some(id_arg(arg, "id")); }
    match arg.ty {
        ScalarType::String => Some(format!("{}.to_string()", rust_str(&prism_util::as_string(node).or_else(|| prism_util::as_symbol(node))?))),
        ScalarType::I64 => Some(format!("{}_i64", prism_util::as_i64(node)?)),
        ScalarType::I32 => Some(format!("{}_i32", prism_util::as_i64(node)?)),
        ScalarType::F64 => Some(format!("{:?}_f64", prism_util::as_f64(node)?)),
        ScalarType::Bool => Some(prism_util::as_bool(node)?.to_string()),
    }
}

fn format_db_target_stmt(qname: &str, tail: &str, exec_arg: &str, in_tx: bool, adapter: SqlAdapter) -> String {
    match (in_tx, adapter) {
        (true, SqlAdapter::Sqlite) => format!("    let _ = crate::db::{qname}_on_conn({exec_arg}{tail})?;\n"),
        (true, _) => format!("    let _ = crate::db::{qname}_on_tx({exec_arg}{tail}).await?;\n"),
        (false, _) => format!("    let _ = crate::db::{qname}({exec_arg}{tail}).await?;\n"),
    }
}

fn lower_def_db_calls(ir: &AxumIr, method: &ModelMethodSpec, exec_arg: &str, in_tx: bool, adapter: SqlAdapter) -> Option<String> {
    let parsed = ruby_prism::parse(method.body_source.as_bytes());
    if parsed.errors().next().is_some() { return None; }
    let stmts: Vec<_> = parsed.node().as_program_node()?.statements().body().iter().collect();
    if stmts.is_empty() { return None; }
    let mut out = String::new();
    for stmt in stmts {
        let call = stmt.as_call_node()?;
        if call.block().is_some() { return None; }
        let recv_ok = call.receiver().is_none_or(|r| r.as_call_node().is_some_and(|c| c.receiver().is_none() && c.name().as_slice() == b"db" && c.arguments().is_none()));
        if !recv_ok { return None; }
        let qname = std::str::from_utf8(call.name().as_slice()).ok()?;
        let specs = ir.sql.queries.iter().find(|q| q.name == qname).map(|q| &q.args)
            .or_else(|| ir.sql.executes.iter().find(|e| e.name == qname).map(|e| &e.args))?;
        let (pos, kw) = split_call_args(&call)?;
        let mut inits = Vec::new();
        for (i, a) in specs.iter().enumerate() {
            let node = kw.get(&a.name).or_else(|| pos.get(i))?;
            inits.push(format!("{}: {}", a.name, lower_cb_literal_or_id(node, a)?));
        }
        let tail = if specs.is_empty() { String::new() } else { format!(", &crate::db::{}Params {{ {} }}", to_pascal(qname), inits.join(", ")) };
        out.push_str(&format_db_target_stmt(qname, &tail, exec_arg, in_tx, adapter));
    }
    Some(out)
}

fn emit_cb_target_body(ir: &AxumIr, model: &ModelSpec, target: &str, exec_arg: &str, in_tx: bool, adapter: SqlAdapter) -> String {
    let specs = ir.sql.queries.iter().find(|q| q.name == target).map(|q| &q.args)
        .or_else(|| ir.sql.executes.iter().find(|e| e.name == target).map(|e| &e.args));
    if let Some(args) = specs.filter(|a| a.len() <= 1) {
        let tail = args.first().map(|arg| format!(", &crate::db::{}Params {{ {}: {} }}", to_pascal(target), arg.name, id_arg(arg, "id"))).unwrap_or_default();
        return format_db_target_stmt(target, &tail, exec_arg, in_tx, adapter);
    }
    if let Some(m) = model.methods.iter().find(|m| !m.is_class && m.name == target && m.params.is_empty()) {
        if let Some(body) = lower_def_db_calls(ir, m, exec_arg, in_tx, adapter) { return body; }
    }
    if !in_tx {
        for om in std::iter::once(model).chain(ir.sql.models.iter()) {
            if let Some(m) = om.methods.iter().find(|m| m.name == target) {
                let fn_name = method_fn_name(om, m);
                let tail = match method_param_types(ir, om, m).first().copied() {
                    Some(ScalarType::String) => ", id.unwrap_or(0).to_string()".to_string(),
                    Some(_) => ", id.unwrap_or(0) as i64".to_string(),
                    None => String::new(),
                };
                return format!("    let _ = crate::model_methods::{fn_name}({exec_arg}{tail}).await?;\n");
            }
        }
    }
    format!("    let _ = ({exec_arg}, id, {:?});\n", target)
}

fn emit_in_tx_cb_fns(ir: &AxumIr, model: &ModelSpec, cb: &CallbackSpec, ci: usize, adapter: SqlAdapter, out: &mut String) {
    let fn_base = in_tx_cb_fn_name(model, ci);
    let target = cb.target_name.as_deref().unwrap_or("");
    let (hdr, exec) = match adapter {
        SqlAdapter::Sqlite => (format!("pub fn {fn_base}_on_conn(conn: &::rusqlite::Connection, id: Option<i64>) -> Result<(), String>"), "conn"),
        SqlAdapter::Mysql => (format!("pub async fn {fn_base}_on_tx(conn: &mut ::sqlx::MySqlConnection, id: Option<i64>) -> Result<(), String>"), "&mut *conn"),
        SqlAdapter::Postgres => (format!("pub async fn {fn_base}_on_tx(conn: &mut ::sqlx::PgConnection, id: Option<i64>) -> Result<(), String>"), "&mut *conn"),
    };
    let tx_body = emit_cb_target_body(ir, model, target, exec, true, adapter);
    let _ = writeln!(out, "#[allow(dead_code, unused_variables)]\n{hdr} {{\n{tx_body}    Ok(())\n}}\n");
    let async_body = emit_cb_target_body(ir, model, target, "db", false, adapter);
    let _ = writeln!(out, "#[allow(dead_code, unused_variables)]\npub async fn {fn_base}(db: &std::sync::Arc<crate::db::DbHandle>, id: Option<i64>) -> Result<(), String> {{\n{async_body}    Ok(())\n}}\n");
}

fn emit_async_cb_fn(ir: &AxumIr, model: &ModelSpec, cb: &CallbackSpec, fn_name: &str, mask_param: &str, adapter: SqlAdapter, out: &mut String) {
    let target = cb.target_name.as_deref().unwrap_or("");
    let body = emit_cb_target_body(ir, model, target, "db", false, adapter);
    let _ = writeln!(out, "#[allow(dead_code, unused_variables)]\npub async fn {fn_name}(db: &std::sync::Arc<crate::db::DbHandle>, id: Option<i64>, {mask_param}: u64) -> Result<(), String> {{");
    if let Some(guard) = dirty_signal_guard_expr(cb, model, &ir.sql, mask_var_name(mask_param)) {
        let _ = writeln!(out, "    if !({guard}) {{ return Ok(()); }}");
    }
    let _ = writeln!(out, "{body}    Ok(())\n}}\n");
}

fn mask_var_name(name: &str) -> &str { name }

fn emit_callback_dispatchers(ir: &AxumIr, adapter: SqlAdapter, out: &mut String) {
    let (mut pc_vars, mut pr_vars) = (Vec::new(), Vec::new());
    for (mi, model) in ir.sql.models.iter().enumerate() {
        for (ci, cb) in model.callbacks.iter().enumerate() {
            if !is_db_callback(ir, model, cb) { continue; }
            if cb.kind.is_in_tx() {
                emit_in_tx_cb_fns(ir, model, cb, ci, adapter, out);
            } else if cb.kind.is_post_commit() {
                let fname = cb_pc_fn(model, ci);
                emit_async_cb_fn(ir, model, cb, &fname, "saved_bits", adapter, out);
                pc_vars.push((fname, post_commit_variant(mi, ci)));
            } else if cb.kind.is_post_rollback() {
                let fname = cb_pr_fn(model, ci);
                emit_async_cb_fn(ir, model, cb, &fname, "dirty_bits", adapter, out);
                pr_vars.push((fname, post_rollback_variant(mi, ci)));
            }
        }
    }
    emit_enum_runner("PostCommit", "run_post_commit", &pc_vars, out);
    emit_enum_runner("PostRollback", "run_post_rollback", &pr_vars, out);
}

fn emit_enum_runner(enum_name: &str, run_fn: &str, variants: &[(String, String)], out: &mut String) {
    let _ = writeln!(out, "#[allow(dead_code)]\n#[derive(Debug, Clone, Copy)]");
    if variants.is_empty() {
        let _ = writeln!(out, "pub enum {enum_name} {{}}\n#[allow(dead_code)]\npub async fn {run_fn}(_db: &std::sync::Arc<crate::db::DbHandle>, cb: {enum_name}) -> Result<(), String> {{ match cb {{}} }}\n");
        return;
    }
    let fields = variants.iter().map(|(_, v)| format!("    {v}(Option<i64>, u64),")).collect::<Vec<_>>().join("\n");
    let arms = variants.iter().map(|(f, v)| format!("        {enum_name}::{v}(id, bits) => {f}(db, id, bits).await,")).collect::<Vec<_>>().join("\n");
    let _ = writeln!(out, "pub enum {enum_name} {{\n{fields}\n}}\n#[allow(dead_code)]\npub async fn {run_fn}(db: &std::sync::Arc<crate::db::DbHandle>, cb: {enum_name}) -> Result<(), String> {{\n    match cb {{\n{arms}\n    }}\n}}\n");
}

struct PkMeta { rf: String, is_int_pk: bool, id_t: String, id_tr: String, destroy_t: String }

fn model_pk_meta(model: &ModelSpec, sql: &SqlIr) -> Option<PkMeta> {
    let tbl = model_table(model, sql.schema.as_ref())?;
    let (pk_name, pk_ty) = model_primary_key(tbl);
    let pk_col = tbl.columns.iter().find(|c| c.name == pk_name)?;
    let rf = rust_field_ident(pk_name);
    let is_int_pk = matches!(pk_ty, ScalarType::I64 | ScalarType::I32) && !pk_col.nullable;
    let mk_id = |b: &str| match (pk_ty, pk_col.nullable) {
        (ScalarType::I64, false) => format!("Some({b}.record.{rf})"),
        (ScalarType::I32, false) => format!("Some({b}.record.{rf} as i64)"),
        (ScalarType::I64, true) => format!("{b}.record.{rf}"),
        (ScalarType::I32, true) => format!("{b}.record.{rf}.map(|v| v as i64)"),
        _ => "None::<i64>".to_string(),
    };
    let destroy_t = match (pk_ty, pk_col.nullable) {
        (ScalarType::String, false) => format!("&t.record.{rf}"),
        (ScalarType::String, true) => format!("t.record.{rf}.clone()"),
        _ => format!("t.record.{rf}"),
    };
    Some(PkMeta { id_t: mk_id("t"), id_tr: mk_id("tracked"), destroy_t, rf, is_int_pk })
}

fn emit_in_tx_calls(ir: &AxumIr, model: &ModelSpec, kinds: &[CallbackKind], id_e: &str, mask_e: &str, adapter: SqlAdapter, conn: &str, ind: &str, out: &mut String) {
    for (ci, cb) in model.callbacks.iter().enumerate() {
        if !kinds.contains(&cb.kind) || !is_db_callback(ir, model, cb) { continue; }
        let fn_base = in_tx_cb_fn_name(model, ci);
        let call = match adapter {
            SqlAdapter::Sqlite => format!("{fn_base}_on_conn({conn}, {id_e})?;"),
            _ => format!("{fn_base}_on_tx({conn}, {id_e}).await?;"),
        };
        if let Some(guard) = dirty_signal_guard_expr(cb, model, &ir.sql, mask_e) {
            let _ = writeln!(out, "{ind}if {guard} {{ {call} }}");
        } else {
            let _ = writeln!(out, "{ind}{call}");
        }
    }
}

fn emit_post_ops(ir: &AxumIr, mi: usize, model: &ModelSpec, ev: CallbackEvent, commit: bool, queue: bool, id_v: &str, bits_v: &str, ind: &str, out: &mut String) {
    for (ci, cb) in model.callbacks.iter().enumerate() {
        let ok = if commit { cb.kind.is_post_commit() } else { cb.kind.is_post_rollback() };
        if !ok || !callback_matches_event(cb, ev) || !is_db_callback(ir, model, cb) { continue; }
        match (commit, queue) {
            (true, false) => { let _ = writeln!(out, "{ind}{}(db, {id_v}, {bits_v}).await.map_err(crate::db::LifecycleError::Failed)?;", cb_pc_fn(model, ci)); }
            (false, false) => { let _ = writeln!(out, "{ind}let _ = {}(db, {id_v}, {bits_v}).await;", cb_pr_fn(model, ci)); }
            (true, true) => { let _ = writeln!(out, "{ind}post_commit.push(PostCommit::{}({id_v}, {bits_v}));", post_commit_variant(mi, ci)); }
            (false, true) => { let _ = writeln!(out, "{ind}post_rollback.push(PostRollback::{}({id_v}, {bits_v}));", post_rollback_variant(mi, ci)); }
        }
    }
}

fn emit_cu_post_branch(ir: &AxumIr, mi: usize, model: &ModelSpec, commit: bool, queue: bool, id_v: &str, bits_v: &str, ind: &str, out: &mut String) {
    let sub = format!("{ind}    ");
    let _ = writeln!(out, "{ind}if is_create {{");
    emit_post_ops(ir, mi, model, CallbackEvent::Create, commit, queue, id_v, bits_v, &sub, out);
    let _ = writeln!(out, "{ind}}} else {{");
    emit_post_ops(ir, mi, model, CallbackEvent::Update, commit, queue, id_v, bits_v, &sub, out);
    let _ = writeln!(out, "{ind}}}");
}

fn emit_persist_steps(ir: &AxumIr, model: &ModelSpec, slug: &str, pk: &PkMeta, adapter: SqlAdapter, conn: &str, rec_var: &str, ind: &str, out: &mut String) {
    let (id_e, mask_e) = if rec_var == "t" { (pk.id_t.as_str(), "t.dirty_bits()") } else { (pk.id_tr.as_str(), "tracked.dirty_bits()") };
    let sub = format!("{ind}    ");
    let (ins, upd) = match adapter {
        SqlAdapter::Sqlite => (format!("crate::db::insert_record_{slug}_on_conn({conn}, &{rec_var}.record)?"), format!("crate::db::update_dirty_{slug}_on_conn({conn}, {rec_var})?")),
        _ => (format!("crate::db::insert_record_{slug}_on_tx({conn}, &{rec_var}.record).await?"), format!("crate::db::update_dirty_{slug}_on_tx({conn}, {rec_var}).await?")),
    };
    let _ = writeln!(out, "{ind}if is_create {{");
    emit_in_tx_calls(ir, model, &[CallbackKind::BeforeSave, CallbackKind::BeforeCreate], id_e, mask_e, adapter, conn, &sub, out);
    let _ = writeln!(out, "{sub}let new_pk = {ins};");
    if pk.is_int_pk { let _ = writeln!(out, "{sub}{rec_var}.record.{} = new_pk;", pk.rf); } else { let _ = writeln!(out, "{sub}let _ = new_pk;"); }
    let _ = writeln!(out, "{sub}{rec_var}.mark_persisted();");
    emit_in_tx_calls(ir, model, &[CallbackKind::AfterCreate, CallbackKind::AfterSave], id_e, mask_e, adapter, conn, &sub, out);
    let _ = writeln!(out, "{ind}}} else {{");
    emit_in_tx_calls(ir, model, &[CallbackKind::BeforeSave, CallbackKind::BeforeUpdate], id_e, mask_e, adapter, conn, &sub, out);
    let _ = writeln!(out, "{sub}let __updated = {upd};");
    let _ = writeln!(out, "{sub}if __updated > 0 {{ {rec_var}.bump_lock_version(); }}");
    emit_in_tx_calls(ir, model, &[CallbackKind::AfterUpdate, CallbackKind::AfterSave], id_e, mask_e, adapter, conn, &sub, out);
    let _ = writeln!(out, "{ind}}}");
}

fn in_tx_sig(prefix: &str, slug: &str, tracked_ty: &str, adapter: SqlAdapter) -> String {
    match adapter {
        SqlAdapter::Sqlite => format!("pub fn {prefix}_tracked_{slug}_in_tx(conn: &::rusqlite::Connection, tracked: &mut {tracked_ty}, post_commit: &mut Vec<PostCommit>, post_rollback: &mut Vec<PostRollback>) -> Result<(), crate::db::LifecycleError>"),
        SqlAdapter::Mysql => format!("pub async fn {prefix}_tracked_{slug}_in_tx(conn: &mut ::sqlx::MySqlConnection, tracked: &mut {tracked_ty}, post_commit: &mut Vec<PostCommit>, post_rollback: &mut Vec<PostRollback>) -> Result<(), crate::db::LifecycleError>"),
        SqlAdapter::Postgres => format!("pub async fn {prefix}_tracked_{slug}_in_tx(conn: &mut ::sqlx::PgConnection, tracked: &mut {tracked_ty}, post_commit: &mut Vec<PostCommit>, post_rollback: &mut Vec<PostRollback>) -> Result<(), crate::db::LifecycleError>"),
    }
}

fn emit_tracked_save_fns(ir: &AxumIr, mi: usize, model: &ModelSpec, pk: &PkMeta, adapter: SqlAdapter, out: &mut String) {
    let slug = to_snake(&model.rust_name());
    let model_lit = rust_str(&model.rust_name());
    let tr = format!("crate::db::{}Tracked", model.rust_name());
    let lock_rf = r2r_sql::model_locking_column(model, model_table(model, ir.sql.schema.as_ref())).map(rust_field_ident);
    let _ = writeln!(out, "#[allow(dead_code, unused_variables, unused_mut)]\npub async fn save_tracked_{slug}(db: &std::sync::Arc<crate::db::DbHandle>, tracked: &mut {tr}) -> Result<(), crate::db::LifecycleError> {{\n    let is_create = !tracked.is_persisted();\n    let ctx = if is_create {{ crate::db::ValidationContext::Create }} else {{ crate::db::ValidationContext::Update }};\n    let ev = if is_create {{ \"create\" }} else {{ \"update\" }};\n    let pre_dirty_bits = tracked.dirty_bits();\n    let mut lifecycle_err: Option<crate::db::LifecycleError> = None;");
    if let Some(ref lrf) = lock_rf { let _ = writeln!(out, "    let __prev_lock = tracked.record.{lrf};"); }
    match adapter {
        SqlAdapter::Sqlite => {
            let _ = writeln!(out, "    let tx_res = db.with_tx(|conn| -> Result<(), String> {{\n        match tracked.run_save_lifecycle(ctx, |t| {{");
            emit_persist_steps(ir, model, &slug, pk, adapter, "conn", "t", "            ", out);
            let _ = writeln!(out, "            Ok(())\n        }}) {{ Ok(()) => Ok(()), Err(e) => {{ lifecycle_err = Some(match e {{ crate::db::LifecycleError::Failed(m) => crate::db::map_persist_err_for({model_lit}, m), o => o }}); Err(String::new()) }} }}\n    }});");
        }
        _ => {
            let _ = writeln!(out, "    let tx_res = match tracked.run_save_before_persist(ctx) {{\n        Err(e) => {{ lifecycle_err = Some(e); Err(String::new()) }}\n        Ok((ar_create, ar_mask)) => match db.begin_tx().await {{\n            Err(e) => Err(e),\n            Ok(mut tx) => {{\n                let sql_res: Result<(), String> = async {{");
            emit_persist_steps(ir, model, &slug, pk, adapter, "&mut *tx", "tracked", "                    ", out);
            let _ = writeln!(out, "                    Ok(())\n                }}.await;\n                let res = match sql_res {{\n                    Ok(()) => match tracked.run_save_after_persist(ar_create, ar_mask) {{ Ok(()) => Ok(()), Err(e) => {{ lifecycle_err = Some(e); Err(String::new()) }} }},\n                    Err(e) => Err(e),\n                }};\n                match res {{ Ok(()) => tx.commit().await.map_err(|e| format!(\"tx commit: {{e}}\" )), Err(e) => {{ let _ = tx.rollback().await; Err(e) }} }}\n            }}\n        }}\n    }};");
        }
    }
    let _ = writeln!(out, "    let row_id = {};\n    match tx_res {{\n        Ok(()) => {{\n            tracked.commit_changes();\n            let saved_bits = tracked.saved_bits();\n            tracked.run_after_commit(ev)?;", pk.id_tr);
    emit_cu_post_branch(ir, mi, model, true, false, "row_id", "saved_bits", "            ", out);
    let _ = writeln!(out, "            Ok(())\n        }}\n        Err(tx_msg) => {{");
    if let Some(ref lrf) = lock_rf { let _ = writeln!(out, "            tracked.record.{lrf} = __prev_lock;"); }
    let _ = writeln!(out, "            let err = lifecycle_err.unwrap_or_else(|| crate::db::map_persist_err_for({model_lit}, tx_msg));\n            if matches!(err, crate::db::LifecycleError::Invalid(_)) {{ return Err(err); }}\n            let _ = tracked.run_after_rollback(ev);");
    emit_cu_post_branch(ir, mi, model, false, false, "row_id", "pre_dirty_bits", "            ", out);
    let _ = writeln!(out, "            Err(err)\n        }}\n    }}\n}}\n");

    let sig = in_tx_sig("save", &slug, &tr, adapter);
    let _ = writeln!(out, "#[allow(dead_code, unused_variables, unused_mut)]\n{sig} {{\n    let is_create = !tracked.is_persisted();\n    let ctx = if is_create {{ crate::db::ValidationContext::Create }} else {{ crate::db::ValidationContext::Update }};\n    let ev = if is_create {{ \"create\" }} else {{ \"update\" }};\n    let pre_dirty_bits = tracked.dirty_bits();");
    if let Some(ref lrf) = lock_rf { let _ = writeln!(out, "    let __prev_lock = tracked.record.{lrf};"); }
    match adapter {
        SqlAdapter::Sqlite => {
            let _ = writeln!(out, "    let res = tracked.run_save_lifecycle(ctx, |t| {{");
            emit_persist_steps(ir, model, &slug, pk, adapter, "conn", "t", "        ", out);
            let _ = writeln!(out, "        Ok(())\n    }}).map_err(|e| match e {{ crate::db::LifecycleError::Failed(m) => crate::db::map_persist_err_for({model_lit}, m), o => o }});");
        }
        _ => {
            let _ = writeln!(out, "    let res = match tracked.run_save_before_persist(ctx) {{\n        Ok((ar_create, ar_mask)) => match async {{");
            emit_persist_steps(ir, model, &slug, pk, adapter, "&mut *conn", "tracked", "            ", out);
            let _ = writeln!(out, "            Ok(())\n        }}.await {{\n            Ok(()) => tracked.run_save_after_persist(ar_create, ar_mask),\n            Err(e) => Err(crate::db::map_persist_err_for({model_lit}, e)),\n        }},\n        Err(e) => Err(e),\n    }};");
        }
    }
    let _ = writeln!(out, "    let row_id = {};\n    match res {{\n        Ok(()) => {{\n            tracked.commit_changes();\n            let saved_bits = tracked.saved_bits();", pk.id_tr);
    emit_cu_post_branch(ir, mi, model, true, true, "row_id", "saved_bits", "            ", out);
    emit_cu_post_branch(ir, mi, model, false, true, "row_id", "saved_bits", "            ", out);
    let _ = writeln!(out, "            Ok(())\n        }}\n        Err(err) => {{");
    if let Some(ref lrf) = lock_rf { let _ = writeln!(out, "            tracked.record.{lrf} = __prev_lock;"); }
    let _ = writeln!(out, "            if !matches!(err, crate::db::LifecycleError::Invalid(_)) {{\n                let _ = tracked.run_after_rollback(ev);");
    emit_cu_post_branch(ir, mi, model, false, true, "row_id", "pre_dirty_bits", "                ", out);
    let _ = writeln!(out, "            }}\n            Err(err)\n        }}\n    }}\n}}\n");
}

fn emit_destroy_steps(ir: &AxumIr, model: &ModelSpec, slug: &str, pk: &PkMeta, adapter: SqlAdapter, conn: &str, rec_var: &str, ind: &str, out: &mut String) {
    let (id_e, mask_e, pk_arg) = if rec_var == "t" {
        (pk.id_t.as_str(), "t.dirty_bits()", pk.destroy_t.clone())
    } else {
        (pk.id_tr.as_str(), "tracked.dirty_bits()", pk.destroy_t.replace("t.record.", "tracked.record."))
    };
    emit_in_tx_calls(ir, model, &[CallbackKind::BeforeDestroy], id_e, mask_e, adapter, conn, ind, out);
    let locked = r2r_sql::model_locking_column(model, model_table(model, ir.sql.schema.as_ref())).is_some();
    match (adapter, locked) {
        (SqlAdapter::Sqlite, true) => { let _ = writeln!(out, "{ind}let _ = crate::db::destroy_record_locked_{slug}_on_conn({conn}, {pk_arg}, {rec_var}.lock_version_value().unwrap_or(0))?;"); }
        (_, true) => { let _ = writeln!(out, "{ind}let _ = crate::db::destroy_record_locked_{slug}_on_tx({conn}, {pk_arg}, {rec_var}.lock_version_value().unwrap_or(0)).await?;"); }
        (SqlAdapter::Sqlite, false) => { let _ = writeln!(out, "{ind}let _ = crate::db::destroy_record_{slug}_on_conn({conn}, {pk_arg})?;"); }
        (_, false) => { let _ = writeln!(out, "{ind}let _ = crate::db::destroy_record_{slug}_on_tx({conn}, {pk_arg}).await?;"); }
    }
    emit_in_tx_calls(ir, model, &[CallbackKind::AfterDestroy], id_e, mask_e, adapter, conn, ind, out);
}

fn emit_tracked_destroy_fns(ir: &AxumIr, mi: usize, model: &ModelSpec, pk: &PkMeta, adapter: SqlAdapter, out: &mut String) {
    let slug = to_snake(&model.rust_name());
    let model_lit = rust_str(&model.rust_name());
    let tr = format!("crate::db::{}Tracked", model.rust_name());
    let _ = writeln!(out, "#[allow(dead_code, unused_variables, unused_mut)]\npub async fn destroy_tracked_{slug}(db: &std::sync::Arc<crate::db::DbHandle>, tracked: &mut {tr}) -> Result<(), crate::db::LifecycleError> {{\n    let pre_dirty_bits = tracked.dirty_bits();\n    let row_id = {};\n    let mut lifecycle_err: Option<crate::db::LifecycleError> = None;", pk.id_tr);
    match adapter {
        SqlAdapter::Sqlite => {
            let _ = writeln!(out, "    let tx_res = db.with_tx(|conn| -> Result<(), String> {{\n        match tracked.run_destroy_lifecycle(|t| {{");
            emit_destroy_steps(ir, model, &slug, pk, adapter, "conn", "t", "            ", out);
            let _ = writeln!(out, "            Ok(())\n        }}) {{ Ok(()) => Ok(()), Err(e) => {{ lifecycle_err = Some(match e {{ crate::db::LifecycleError::Failed(m) => crate::db::map_persist_err_for({model_lit}, m), o => o }}); Err(String::new()) }} }}\n    }});");
        }
        _ => {
            let _ = writeln!(out, "    let tx_res = match tracked.run_destroy_before_persist() {{\n        Err(e) => {{ lifecycle_err = Some(e); Err(String::new()) }}\n        Ok(ar_mask) => match db.begin_tx().await {{\n            Err(e) => Err(e),\n            Ok(mut tx) => {{\n                let sql_res: Result<(), String> = async {{");
            emit_destroy_steps(ir, model, &slug, pk, adapter, "&mut *tx", "tracked", "                    ", out);
            let _ = writeln!(out, "                    Ok(())\n                }}.await;\n                let res = match sql_res {{\n                    Ok(()) => match tracked.run_destroy_after_persist(ar_mask) {{ Ok(()) => Ok(()), Err(e) => {{ lifecycle_err = Some(e); Err(String::new()) }} }},\n                    Err(e) => Err(e),\n                }};\n                match res {{ Ok(()) => tx.commit().await.map_err(|e| format!(\"tx commit: {{e}}\" )), Err(e) => {{ let _ = tx.rollback().await; Err(e) }} }}\n            }}\n        }}\n    }};");
        }
    }
    let _ = writeln!(out, "    match tx_res {{\n        Ok(()) => {{\n            tracked.commit_changes();\n            let saved_bits = tracked.saved_bits();\n            tracked.run_after_commit(\"destroy\")?;");
    emit_post_ops(ir, mi, model, CallbackEvent::Destroy, true, false, "row_id", "saved_bits", "            ", out);
    let _ = writeln!(out, "            Ok(())\n        }}\n        Err(tx_msg) => {{\n            let err = lifecycle_err.unwrap_or_else(|| crate::db::map_persist_err_for({model_lit}, tx_msg));\n            let _ = tracked.run_after_rollback(\"destroy\");");
    emit_post_ops(ir, mi, model, CallbackEvent::Destroy, false, false, "row_id", "pre_dirty_bits", "            ", out);
    let _ = writeln!(out, "            Err(err)\n        }}\n    }}\n}}\n");

    let sig = in_tx_sig("destroy", &slug, &tr, adapter);
    let _ = writeln!(out, "#[allow(dead_code, unused_variables, unused_mut)]\n{sig} {{\n    let pre_dirty_bits = tracked.dirty_bits();\n    let row_id = {};", pk.id_tr);
    match adapter {
        SqlAdapter::Sqlite => {
            let _ = writeln!(out, "    let res = tracked.run_destroy_lifecycle(|t| {{");
            emit_destroy_steps(ir, model, &slug, pk, adapter, "conn", "t", "        ", out);
            let _ = writeln!(out, "        Ok(())\n    }}).map_err(|e| match e {{ crate::db::LifecycleError::Failed(m) => crate::db::map_persist_err_for({model_lit}, m), o => o }});");
        }
        _ => {
            let _ = writeln!(out, "    let res = match tracked.run_destroy_before_persist() {{\n        Ok(ar_mask) => match async {{");
            emit_destroy_steps(ir, model, &slug, pk, adapter, "&mut *conn", "tracked", "            ", out);
            let _ = writeln!(out, "            Ok(())\n        }}.await {{\n            Ok(()) => tracked.run_destroy_after_persist(ar_mask),\n            Err(e) => Err(crate::db::map_persist_err_for({model_lit}, e)),\n        }},\n        Err(e) => Err(e),\n    }};");
        }
    }
    let _ = writeln!(out, "    match res {{\n        Ok(()) => {{\n            tracked.commit_changes();\n            let saved_bits = tracked.saved_bits();");
    emit_post_ops(ir, mi, model, CallbackEvent::Destroy, true, true, "row_id", "saved_bits", "            ", out);
    emit_post_ops(ir, mi, model, CallbackEvent::Destroy, false, true, "row_id", "saved_bits", "            ", out);
    let _ = writeln!(out, "            Ok(())\n        }}\n        Err(err) => {{\n            let _ = tracked.run_after_rollback(\"destroy\");");
    emit_post_ops(ir, mi, model, CallbackEvent::Destroy, false, true, "row_id", "pre_dirty_bits", "            ", out);
    let _ = writeln!(out, "            Err(err)\n        }}\n    }}\n}}\n");
}

/// Emit all DB callback dispatchers (`PostCommit`, `PostRollback`, in-tx callbacks) and tracked persistence helpers.
pub(crate) fn emit_all_callbacks_and_tracked_persistence(ir: &AxumIr, out: &mut String) {
    let adapter = ir.sql.database.as_ref().map(|d| d.adapter).unwrap_or(SqlAdapter::Sqlite);
    emit_callback_dispatchers(ir, adapter, out);
    if ir.sql.database.is_none() { return; }
    for (mi, model) in ir.sql.models.iter().enumerate() {
        let Some(pk) = model_pk_meta(model, &ir.sql) else { continue };
        emit_tracked_save_fns(ir, mi, model, &pk, adapter, out);
        emit_tracked_destroy_fns(ir, mi, model, &pk, adapter, out);
    }
}
