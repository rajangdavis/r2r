//! Adapter-native partial dirty-column UPDATE, single-row insert, and single-row destroy helpers
//! with optimistic locking, atomic counter caches, counter resets, and nested-attribute writers.

use crate::emit::{emit_otel_async_close, emit_otel_async_open, emit_otel_sync_close, emit_otel_sync_open, rust_str_lit, to_snake};
use crate::emit_model_encrypts::{col_has_write_crypto, emit_partial_dirty_pre_encrypts, emit_partial_insert_pre_encrypts};
use crate::emit_model_mysql_ext::emit_mysql_pool_wrapper;
use crate::emit_model_pg_ext::emit_pg_pool_wrapper;
use crate::emit_model_r2::{emit_cc_after_destroy, emit_cc_after_insert, emit_cc_after_update, emit_cc_before_destroy, emit_mysql_nested_writers, emit_pg_nested_writers, emit_reset_counters, emit_sqlite_nested_writers, pk_i64_expr, resolve_counter_caches, R2Adapter};
use crate::emit_model_sqlite_ext::emit_sqlite_async_wrapper;
use crate::emit_sqlite_cache::SqliteCachePlan;
use crate::ir::{RecordFieldSpec, SqlIr};
use crate::model::{model_primary_key, model_table, schema_col_to_scalar, table_to_record_fields, ModelSpec};
use crate::model_ext::rust_field_ident;
use crate::schema::{TableColumnSpec, TableSpec};
use r2r_core::types::ScalarType;
use r2r_record::model_locking_column;
use std::fmt::Write as _;

fn dirty_const_name(col: &str) -> String {
    let upper: String = col.chars().map(|ch| if ch.is_ascii_alphanumeric() { ch.to_ascii_uppercase() } else { '_' }).collect();
    format!("DIRTY_{upper}")
}

struct PartialTarget<'a> {
    m: &'a ModelSpec,
    table: &'a TableSpec,
    pk_col: &'a TableColumnSpec,
    pk_idx: usize,
    fields: Vec<RecordFieldSpec>,
    lock_col: Option<(&'a TableColumnSpec, usize)>,
}

fn collect_targets<'a>(ir: &'a SqlIr) -> Vec<PartialTarget<'a>> {
    let mut out = Vec::new();
    for m in &ir.models {
        let Some(table) = model_table(m, ir.schema.as_ref()) else { continue; };
        let (pk_name, _) = model_primary_key(table);
        let Some((pk_idx, pk_col)) = table.columns.iter().enumerate().find(|(_, c)| c.name == pk_name) else { continue; };
        let fields = table_to_record_fields(table);
        if fields.len() != table.columns.len() { continue; }
        let lock_col = model_locking_column(m, Some(table))
            .and_then(|lc| table.columns.iter().enumerate().find(|(_, c)| c.name == lc).map(|(i, c)| (c, i)));
        out.push(PartialTarget { m, table, pk_col, pk_idx, fields, lock_col });
    }
    out
}

fn sqlx_bind_expr(f: &RecordFieldSpec, prefix: &str) -> String {
    let rf = rust_field_ident(&f.name);
    match (f.ty, f.optional) {
        (ScalarType::String, false) => format!("{prefix}.{rf}.as_str()"),
        (ScalarType::String, true) => format!("{prefix}.{rf}.as_deref()"),
        _ => format!("{prefix}.{rf}"),
    }
}

fn pk_return_expr(pk_col: &TableColumnSpec, pk_rf: &str) -> String {
    if schema_col_to_scalar(pk_col.col_type) == ScalarType::String { format!("rec.{pk_rf}.clone()") } else { format!("rec.{pk_rf}") }
}

fn pk_param_type(pk_col: &TableColumnSpec) -> String {
    let sc = schema_col_to_scalar(pk_col.col_type);
    if sc == ScalarType::String && !pk_col.nullable { "&str".to_string() }
    else if pk_col.nullable { format!("Option<{}>", sc.as_rust()) }
    else { sc.as_rust().to_string() }
}

fn build_dirty_mask_expr(t: &PartialTarget<'_>, model: &str) -> String {
    let mut expr = "tracked.dirty_bits()".to_string();
    if t.pk_idx < 64 { let _ = write!(expr, " & !{model}::{}", dirty_const_name(&t.pk_col.name)); }
    if let Some((lc, lidx)) = t.lock_col {
        if lidx < 64 { let _ = write!(expr, " & !{model}::{}", dirty_const_name(&lc.name)); }
    }
    expr
}

fn emit_sqlite_tx_wrapper(fn_name: &str, params_sig: &str, params_arg: &str, ret_ty: &str, enable_otel: bool, out: &mut String) {
    let _ = writeln!(out, "#[allow(dead_code)]\npub async fn {fn_name}(handle: &DbHandle{params_sig}) -> Result<{ret_ty}, String> {{\n    let _gate = handle.writer_gate.acquire().await;");
    emit_otel_sync_open(out, ret_ty, enable_otel);
    let _ = writeln!(out, "    handle.with_tx(|conn| {fn_name}_on_conn(conn{params_arg}))");
    emit_otel_sync_close(out, fn_name, enable_otel);
    let _ = writeln!(out, "}}\n");
}

fn emit_sqlx_tx_wrapper(db_sys: &str, fn_name: &str, params_sig: &str, params_arg: &str, ret_ty: &str, enable_otel: bool, out: &mut String) {
    let _ = writeln!(out, "#[allow(dead_code)]\npub async fn {fn_name}(handle: &DbHandle{params_sig}) -> Result<{ret_ty}, String> {{");
    emit_otel_async_open(out, ret_ty, enable_otel);
    let _ = writeln!(out, "    let mut tx = handle.begin_tx().await?;\n    let res = {fn_name}_on_tx(&mut *tx{params_arg}).await?;\n    tx.commit().await.map_err(|e| format!(\"{fn_name} commit: {{e}}\"))?;\n    Ok(res)");
    emit_otel_async_close(out, db_sys, fn_name, enable_otel);
    let _ = writeln!(out, "}}\n");
}

/// Emit SQLite `update_dirty_*`, `insert_record_*`, `destroy_record_*`, `destroy_record_locked_*`,
/// `reset_counters_*`, and nested-attribute writers.
pub(crate) fn emit_sqlite_model_partial_updates(ir: &SqlIr, cache_plan: &SqliteCachePlan, enable_otel: bool, out: &mut String) {
    for t in collect_targets(ir) {
        let (model, tbl, pk) = (t.m.rust_name(), &t.table.name, &t.pk_col.name);
        let (slug, tracked, pk_rf) = (to_snake(&model), format!("{model}Tracked"), rust_field_ident(pk));
        let (pk_sc, pk_param) = (schema_col_to_scalar(t.pk_col.col_type), pk_param_type(t.pk_col));
        let (pk_rust, is_int_pk) = (pk_sc.as_rust(), matches!(pk_sc, ScalarType::I64 | ScalarType::I32) && !t.pk_col.nullable);
        let wmask = cache_plan.table_bit(tbl);
        let ccs = resolve_counter_caches(t.m, ir);
        let has_cc = !ccs.is_empty();
        let lock_name = t.lock_col.map(|(c, _)| c.name.as_str());
        let dirty_expr = build_dirty_mask_expr(&t, &model);
        let dirty_cols: Vec<(usize, &RecordFieldSpec)> = t.fields.iter().enumerate()
            .filter(|(i, f)| *i < 64 && f.name != *pk && lock_name != Some(f.name.as_str())).collect();
        if dirty_cols.is_empty() {
            let _ = writeln!(out, "#[allow(dead_code)]\npub fn update_dirty_{slug}_on_conn(_conn: &::rusqlite::Connection, _tracked: &{tracked}) -> Result<u64, String> {{ Ok(0) }}\n");
            let _ = writeln!(out, "#[allow(dead_code)]\npub async fn update_dirty_{slug}(_handle: &DbHandle, _tracked: &{tracked}) -> Result<u64, String> {{ guard_write_role(current_db_role())?; Ok(0) }}\n");
        } else {
            let _ = writeln!(out, "#[allow(dead_code)]\npub fn update_dirty_{slug}_on_conn(conn: &::rusqlite::Connection, tracked: &{tracked}) -> Result<u64, String> {{\n    let dirty = {dirty_expr};\n    if dirty == 0 {{ return Ok(0); }}");
            emit_partial_dirty_pre_encrypts(t.m, &dirty_cols, &model, "    ", out);
            let _ = writeln!(out, "    let mut sets: Vec<&'static str> = Vec::new();\n    let mut params: Vec<&dyn ::rusqlite::ToSql> = Vec::new();");
            for (_, f) in &dirty_cols {
                let (cname, rf, lit) = (dirty_const_name(&f.name), rust_field_ident(&f.name), rust_str_lit(&format!("{} = ?", f.name)));
                let val_ref = if col_has_write_crypto(t.m, &f.name) { format!("__enc_{rf}") } else { format!("tracked.record.{rf}") };
                let _ = writeln!(out, "    if (dirty & {model}::{cname}) != 0 {{ sets.push({lit}); params.push(&{val_ref}); }}");
            }
            let _ = writeln!(out, "    if sets.is_empty() {{ return Ok(0); }}\n    db_note_table_write({wmask:#x}u64);");
            if let Some((lc, _)) = t.lock_col {
                let (lcol, set_lit) = (&lc.name, rust_str_lit(&format!("{} = COALESCE({}, 0) + 1", lc.name, lc.name)));
                let pk_id = pk_i64_expr(t.pk_col, &format!("tracked.record.{pk_rf}"));
                let _ = writeln!(out, "    let expected_ver: i64 = tracked.lock_version_value().unwrap_or(0);\n    sets.push({set_lit});\n    params.push(&tracked.record.{pk_rf});\n    params.push(&expected_ver);\n    let sql = format!(\"UPDATE {tbl} SET {{}} WHERE {pk} = ? AND {lcol} = ?\", sets.join(\", \"));");
                let _ = writeln!(out, "    let n = conn.execute(&sql, ::rusqlite::params_from_iter(params)).map_err(|e| format!(\"update_dirty `{slug}`: {{e}}\"))?;\n    if n == 0 {{ return Err(format!(\"__r2r_stale_object:{{}}:{{expected_ver}}\", {pk_id})); }}");
            } else {
                let _ = writeln!(out, "    params.push(&tracked.record.{pk_rf});\n    let sql = format!(\"UPDATE {tbl} SET {{}} WHERE {pk} = ?\", sets.join(\", \"));\n    let n = conn.execute(&sql, ::rusqlite::params_from_iter(params)).map_err(|e| format!(\"update_dirty `{slug}`: {{e}}\"))?;");
            }
            if has_cc {
                let _ = writeln!(out, "    if n > 0 {{");
                emit_cc_after_update(R2Adapter::Sqlite, &ccs, Some(cache_plan), "        ", out);
                let _ = writeln!(out, "    }}");
            }
            let _ = writeln!(out, "    Ok(n as u64)\n}}\n");
            if has_cc {
                let _ = writeln!(out, "#[allow(dead_code)]\npub async fn update_dirty_{slug}(handle: &DbHandle, tracked: &{tracked}) -> Result<u64, String> {{\n    guard_write_role(current_db_role())?;\n    if ({dirty_expr}) == 0 {{ return Ok(0); }}\n    let _gate = handle.writer_gate.acquire().await;");
                emit_otel_sync_open(out, "u64", enable_otel);
                let _ = writeln!(out, "    handle.with_tx(|conn| update_dirty_{slug}_on_conn(conn, tracked))");
                emit_otel_sync_close(out, &format!("update_dirty_{slug}"), enable_otel);
                let _ = writeln!(out, "}}\n");
            } else {
                let _ = writeln!(out, "#[allow(dead_code)]\npub async fn update_dirty_{slug}(handle: &DbHandle, tracked: &{tracked}) -> Result<u64, String> {{\n    guard_write_role(current_db_role())?;\n    if ({dirty_expr}) == 0 {{ return Ok(0); }}\n    let _gate = handle.writer_gate.acquire().await;");
                emit_otel_sync_open(out, "u64", enable_otel);
                let _ = writeln!(out, "    let conn = handle.lock_writer()?;\n    DB_WAL_PAGES.with(|p| p.set(0));\n    db_clear_table_write_mask();\n    let out = update_dirty_{slug}_on_conn(&conn, tracked);\n    if out.is_ok() {{ handle.note_write_commit(&conn); }} else {{ DB_WAL_PAGES.with(|p| p.set(0)); db_clear_table_write_mask(); }}\n    out");
                emit_otel_sync_close(out, &format!("update_dirty_{slug}"), enable_otel);
                let _ = writeln!(out, "}}\n");
            }
        }
        let all_cols: Vec<&RecordFieldSpec> = t.fields.iter().collect();
        let non_pk_cols: Vec<&RecordFieldSpec> = t.fields.iter().filter(|f| f.name != *pk).collect();
        let _ = writeln!(out, "#[allow(dead_code)]\npub fn insert_record_{slug}_on_conn(conn: &::rusqlite::Connection, rec: &{model}) -> Result<{pk_rust}, String> {{\n    db_note_table_write({wmask:#x}u64);");
        emit_partial_insert_pre_encrypts(t.m, &t.fields, "    ", out);
        if is_int_pk {
            let _ = writeln!(out, "    let __out_id = if rec.{pk_rf} == 0 {{");
            emit_sqlite_insert_exec(tbl, t.m, &non_pk_cols, &slug, "        ", out);
            let _ = writeln!(out, "        conn.last_insert_rowid() as {pk_rust}\n    }} else {{");
            emit_sqlite_insert_exec(tbl, t.m, &all_cols, &slug, "        ", out);
            let _ = writeln!(out, "        rec.{pk_rf}\n    }};");
        } else {
            emit_sqlite_insert_exec(tbl, t.m, &all_cols, &slug, "    ", out);
            let _ = writeln!(out, "    let __out_id = {};", pk_return_expr(t.pk_col, &pk_rf));
        }
        if has_cc { emit_cc_after_insert(R2Adapter::Sqlite, &ccs, Some(cache_plan), "    ", out); }
        let _ = writeln!(out, "    Ok(__out_id)\n}}\n");
        if has_cc { emit_sqlite_tx_wrapper(&format!("insert_record_{slug}"), &format!(", rec: &{model}"), ", rec", pk_rust, enable_otel, out); }
        else { emit_sqlite_async_wrapper(&format!("insert_record_{slug}"), &format!(", rec: &{model}"), ", rec", pk_rust, "lock_writer", enable_otel, out); }
        let del_sql = rust_str_lit(&format!("DELETE FROM {tbl} WHERE {pk} = ?1"));
        let _ = writeln!(out, "#[allow(dead_code)]\npub fn destroy_record_{slug}_on_conn(conn: &::rusqlite::Connection, pk: {pk_param}) -> Result<u64, String> {{\n    db_note_table_write({wmask:#x}u64);");
        if has_cc { emit_cc_before_destroy(R2Adapter::Sqlite, tbl, pk, "", &ccs, "    ", out); }
        let _ = writeln!(out, "    let n = conn.execute({del_sql}, (pk,)).map_err(|e| format!(\"destroy_record `{slug}`: {{e}}\"))?;");
        if has_cc { let _ = writeln!(out, "    if n > 0 {{"); emit_cc_after_destroy(R2Adapter::Sqlite, &ccs, Some(cache_plan), "        ", out); let _ = writeln!(out, "    }}"); }
        let _ = writeln!(out, "    Ok(n as u64)\n}}\n");
        if has_cc { emit_sqlite_tx_wrapper(&format!("destroy_record_{slug}"), &format!(", pk: {pk_param}"), ", pk", "u64", enable_otel, out); }
        else { emit_sqlite_async_wrapper(&format!("destroy_record_{slug}"), &format!(", pk: {pk_param}"), ", pk", "u64", "lock_writer", enable_otel, out); }
        if let Some((lc, _)) = t.lock_col {
            let ldel_sql = rust_str_lit(&format!("DELETE FROM {tbl} WHERE {pk} = ?1 AND {} = ?2", lc.name));
            let pk_id = pk_i64_expr(t.pk_col, "pk");
            let _ = writeln!(out, "#[allow(dead_code)]\npub fn destroy_record_locked_{slug}_on_conn(conn: &::rusqlite::Connection, pk: {pk_param}, expected_version: i64) -> Result<u64, String> {{\n    db_note_table_write({wmask:#x}u64);");
            if has_cc { emit_cc_before_destroy(R2Adapter::Sqlite, tbl, pk, "", &ccs, "    ", out); }
            let _ = writeln!(out, "    let n = conn.execute({ldel_sql}, (pk, expected_version)).map_err(|e| format!(\"destroy_record_locked `{slug}`: {{e}}\"))?;\n    if n == 0 {{ return Err(format!(\"__r2r_stale_object:{{}}:{{expected_version}}\", {pk_id})); }}");
            if has_cc { emit_cc_after_destroy(R2Adapter::Sqlite, &ccs, Some(cache_plan), "    ", out); }
            let _ = writeln!(out, "    Ok(n as u64)\n}}\n");
            if has_cc { emit_sqlite_tx_wrapper(&format!("destroy_record_locked_{slug}"), &format!(", pk: {pk_param}, expected_version: i64"), ", pk, expected_version", "u64", enable_otel, out); }
            else { emit_sqlite_async_wrapper(&format!("destroy_record_locked_{slug}"), &format!(", pk: {pk_param}, expected_version: i64"), ", pk, expected_version", "u64", "lock_writer", enable_otel, out); }
        }
    }
    emit_reset_counters(R2Adapter::Sqlite, ir, Some(cache_plan), enable_otel, out);
    emit_sqlite_nested_writers(ir, out);
}

fn emit_sqlite_insert_exec(tbl: &str, model: &ModelSpec, cols: &[&RecordFieldSpec], slug: &str, ind: &str, out: &mut String) {
    if cols.is_empty() {
        let sql = rust_str_lit(&format!("INSERT INTO {tbl} DEFAULT VALUES"));
        let _ = writeln!(out, "{ind}conn.execute({sql}, ()).map_err(|e| format!(\"insert_record `{slug}`: {{e}}\"))?;");
        return;
    }
    let names: Vec<&str> = cols.iter().map(|f| f.name.as_str()).collect();
    let qms: Vec<String> = (1..=cols.len()).map(|i| format!("?{i}")).collect();
    let sql = rust_str_lit(&format!("INSERT INTO {tbl} ({}) VALUES ({})", names.join(", "), qms.join(", ")));
    let refs: Vec<String> = cols.iter().map(|f| {
        let rf = rust_field_ident(&f.name);
        if col_has_write_crypto(model, &f.name) { format!("&__enc_{rf}") } else { format!("&rec.{rf}") }
    }).collect();
    let _ = writeln!(out, "{ind}let params: [&dyn ::rusqlite::ToSql; {}] = [{}];\n{ind}conn.execute({sql}, ::rusqlite::params_from_iter(params)).map_err(|e| format!(\"insert_record `{slug}`: {{e}}\"))?;", cols.len(), refs.join(", "));
}

/// Emit MySQL `update_dirty_*`, `insert_record_*`, `destroy_record_*`, `destroy_record_locked_*`,
/// `reset_counters_*`, and nested-attribute writers.
pub(crate) fn emit_mysql_model_partial_updates(ir: &SqlIr, enable_otel: bool, out: &mut String) {
    for t in collect_targets(ir) {
        let (model, tbl, pk) = (t.m.rust_name(), &t.table.name, &t.pk_col.name);
        let (slug, tracked, pk_rf) = (to_snake(&model), format!("{model}Tracked"), rust_field_ident(pk));
        let (pk_sc, pk_param) = (schema_col_to_scalar(t.pk_col.col_type), pk_param_type(t.pk_col));
        let (pk_rust, is_int_pk) = (pk_sc.as_rust(), matches!(pk_sc, ScalarType::I64 | ScalarType::I32) && !t.pk_col.nullable);
        let ccs = resolve_counter_caches(t.m, ir);
        let has_cc = !ccs.is_empty();
        let lock_name = t.lock_col.map(|(c, _)| c.name.as_str());
        let dirty_expr = build_dirty_mask_expr(&t, &model);
        let dirty_cols: Vec<(usize, &RecordFieldSpec)> = t.fields.iter().enumerate()
            .filter(|(i, f)| *i < 64 && f.name != *pk && lock_name != Some(f.name.as_str())).collect();
        let (tx_sig_open, tx_where, exec_ref) = if has_cc {
            ("conn: &mut ::sqlx::mysql::MySqlConnection", "", "&mut *conn")
        } else {
            ("exec: E", " where E: ::sqlx::Executor<'e, Database = ::sqlx::MySql>", "exec")
        };
        let tx_gen = if has_cc { "" } else { "<'e, E>" };
        if dirty_cols.is_empty() {
            let _ = writeln!(out, "#[allow(dead_code)]\npub async fn update_dirty_{slug}_on_tx{tx_gen}(_{tx_sig_open}, _tracked: &{tracked}) -> Result<u64, String>{tx_where} {{ Ok(0) }}\n");
            let _ = writeln!(out, "#[allow(dead_code)]\npub async fn update_dirty_{slug}(_handle: &DbHandle, _tracked: &{tracked}) -> Result<u64, String> {{ guard_write_role(current_db_role())?; Ok(0) }}\n");
        } else {
            let _ = writeln!(out, "#[allow(dead_code)]\npub async fn update_dirty_{slug}_on_tx{tx_gen}({tx_sig_open}, tracked: &{tracked}) -> Result<u64, String>{tx_where} {{\n    let dirty = {dirty_expr};\n    if dirty == 0 {{ return Ok(0); }}\n    let mut sets: Vec<&'static str> = Vec::new();");
            for (_, f) in &dirty_cols {
                let (cname, lit) = (dirty_const_name(&f.name), rust_str_lit(&format!("{} = ?", f.name)));
                let _ = writeln!(out, "    if (dirty & {model}::{cname}) != 0 {{ sets.push({lit}); }}");
            }
            let _ = writeln!(out, "    if sets.is_empty() {{ return Ok(0); }}");
            if let Some((lc, _)) = t.lock_col {
                let (lcol, set_lit) = (&lc.name, rust_str_lit(&format!("{} = COALESCE({}, 0) + 1", lc.name, lc.name)));
                let _ = writeln!(out, "    let expected_ver: i64 = tracked.lock_version_value().unwrap_or(0);\n    sets.push({set_lit});\n    let sql = format!(\"UPDATE {tbl} SET {{}} WHERE {pk} = ? AND {lcol} = ?\", sets.join(\", \"));");
            } else {
                let _ = writeln!(out, "    let sql = format!(\"UPDATE {tbl} SET {{}} WHERE {pk} = ?\", sets.join(\", \"));");
            }
            emit_partial_dirty_pre_encrypts(t.m, &dirty_cols, &model, "    ", out);
            let _ = writeln!(out, "    let mut q = ::sqlx::query(::sqlx::AssertSqlSafe(sql));");
            for (_, f) in &dirty_cols {
                let (cname, rf) = (dirty_const_name(&f.name), rust_field_ident(&f.name));
                let be = if col_has_write_crypto(t.m, &f.name) {
                    if f.optional { format!("__enc_{rf}.as_deref()") } else { format!("__enc_{rf}.as_deref().unwrap_or(\"\")") }
                } else { sqlx_bind_expr(f, "tracked.record") };
                let _ = writeln!(out, "    if (dirty & {model}::{cname}) != 0 {{ q = q.bind({be}); }}");
            }
            let _ = writeln!(out, "    q = q.bind({});", sqlx_bind_expr(&t.fields[t.pk_idx], "tracked.record"));
            if let Some((lc, _)) = t.lock_col {
                let lbind = if schema_col_to_scalar(lc.col_type) == ScalarType::I32 { "expected_ver as i32" } else { "expected_ver" };
                let pk_id = pk_i64_expr(t.pk_col, &format!("tracked.record.{pk_rf}"));
                let _ = writeln!(out, "    q = q.bind({lbind});\n    let done = q.execute({exec_ref}).await.map_err(|e| format!(\"update_dirty `{slug}`: {{e}}\"))?;\n    let n = done.rows_affected();\n    if n == 0 {{ return Err(format!(\"__r2r_stale_object:{{}}:{{expected_ver}}\", {pk_id})); }}");
            } else {
                let _ = writeln!(out, "    let done = q.execute({exec_ref}).await.map_err(|e| format!(\"update_dirty `{slug}`: {{e}}\"))?;\n    let n = done.rows_affected();");
            }
            if has_cc { let _ = writeln!(out, "    if n > 0 {{"); emit_cc_after_update(R2Adapter::Mysql, &ccs, None, "        ", out); let _ = writeln!(out, "    }}"); }
            let _ = writeln!(out, "    Ok(n)\n}}\n");
            let _ = writeln!(out, "#[allow(dead_code)]\npub async fn update_dirty_{slug}(handle: &DbHandle, tracked: &{tracked}) -> Result<u64, String> {{\n    guard_write_role(current_db_role())?;\n    if ({dirty_expr}) == 0 {{ return Ok(0); }}");
            emit_otel_async_open(out, "u64", enable_otel);
            if has_cc { let _ = writeln!(out, "    let mut tx = handle.begin_tx().await?;\n    let n = update_dirty_{slug}_on_tx(&mut *tx, tracked).await?;\n    tx.commit().await.map_err(|e| format!(\"update_dirty `{slug}` commit: {{e}}\"))?;\n    Ok(n)"); }
            else { let _ = writeln!(out, "    update_dirty_{slug}_on_tx(handle.write_pool(), tracked).await"); }
            emit_otel_async_close(out, "mysql", &format!("update_dirty_{slug}"), enable_otel);
            let _ = writeln!(out, "}}\n");
        }
        let all_cols: Vec<&RecordFieldSpec> = t.fields.iter().collect();
        let non_pk_cols: Vec<&RecordFieldSpec> = t.fields.iter().filter(|f| f.name != *pk).collect();
        let _ = writeln!(out, "#[allow(dead_code)]\npub async fn insert_record_{slug}_on_tx{tx_gen}({tx_sig_open}, rec: &{model}) -> Result<{pk_rust}, String>{tx_where} {{");
        emit_partial_insert_pre_encrypts(t.m, &t.fields, "    ", out);
        if is_int_pk {
            let _ = writeln!(out, "    let __out_id = if rec.{pk_rf} == 0 {{");
            emit_mysql_insert_exec(tbl, t.m, &non_pk_cols, &slug, exec_ref, "        ", out);
            let _ = writeln!(out, "        done.last_insert_id() as {pk_rust}\n    }} else {{");
            emit_mysql_insert_exec(tbl, t.m, &all_cols, &slug, exec_ref, "        ", out);
            let _ = writeln!(out, "        let _ = done;\n        rec.{pk_rf}\n    }};");
        } else {
            emit_mysql_insert_exec(tbl, t.m, &all_cols, &slug, exec_ref, "    ", out);
            let _ = writeln!(out, "    let _ = done;\n    let __out_id = {};", pk_return_expr(t.pk_col, &pk_rf));
        }
        if has_cc { emit_cc_after_insert(R2Adapter::Mysql, &ccs, None, "    ", out); }
        let _ = writeln!(out, "    Ok(__out_id)\n}}\n");
        if has_cc { emit_sqlx_tx_wrapper("mysql", &format!("insert_record_{slug}"), &format!(", rec: &{model}"), ", rec", pk_rust, enable_otel, out); }
        else { emit_mysql_pool_wrapper(&format!("insert_record_{slug}"), &format!(", rec: &{model}"), ", rec", pk_rust, enable_otel, out); }
        let del_sql = rust_str_lit(&format!("DELETE FROM {tbl} WHERE {pk} = ?"));
        let _ = writeln!(out, "#[allow(dead_code)]\npub async fn destroy_record_{slug}_on_tx{tx_gen}({tx_sig_open}, pk: {pk_param}) -> Result<u64, String>{tx_where} {{");
        if has_cc { emit_cc_before_destroy(R2Adapter::Mysql, tbl, pk, "", &ccs, "    ", out); }
        let _ = writeln!(out, "    let done = ::sqlx::query({del_sql}).bind(pk).execute({exec_ref}).await.map_err(|e| format!(\"destroy_record `{slug}`: {{e}}\"))?;\n    let n = done.rows_affected();");
        if has_cc { let _ = writeln!(out, "    if n > 0 {{"); emit_cc_after_destroy(R2Adapter::Mysql, &ccs, None, "        ", out); let _ = writeln!(out, "    }}"); }
        let _ = writeln!(out, "    Ok(n)\n}}\n");
        if has_cc { emit_sqlx_tx_wrapper("mysql", &format!("destroy_record_{slug}"), &format!(", pk: {pk_param}"), ", pk", "u64", enable_otel, out); }
        else { emit_mysql_pool_wrapper(&format!("destroy_record_{slug}"), &format!(", pk: {pk_param}"), ", pk", "u64", enable_otel, out); }
        if let Some((lc, _)) = t.lock_col {
            let ldel_sql = rust_str_lit(&format!("DELETE FROM {tbl} WHERE {pk} = ? AND {} = ?", lc.name));
            let lbind = if schema_col_to_scalar(lc.col_type) == ScalarType::I32 { "expected_version as i32" } else { "expected_version" };
            let pk_id = pk_i64_expr(t.pk_col, "pk");
            let _ = writeln!(out, "#[allow(dead_code)]\npub async fn destroy_record_locked_{slug}_on_tx{tx_gen}({tx_sig_open}, pk: {pk_param}, expected_version: i64) -> Result<u64, String>{tx_where} {{");
            if has_cc { emit_cc_before_destroy(R2Adapter::Mysql, tbl, pk, "", &ccs, "    ", out); }
            let _ = writeln!(out, "    let done = ::sqlx::query({ldel_sql}).bind(pk).bind({lbind}).execute({exec_ref}).await.map_err(|e| format!(\"destroy_record_locked `{slug}`: {{e}}\"))?;\n    let n = done.rows_affected();\n    if n == 0 {{ return Err(format!(\"__r2r_stale_object:{{}}:{{expected_version}}\", {pk_id})); }}");
            if has_cc { emit_cc_after_destroy(R2Adapter::Mysql, &ccs, None, "    ", out); }
            let _ = writeln!(out, "    Ok(n)\n}}\n");
            if has_cc { emit_sqlx_tx_wrapper("mysql", &format!("destroy_record_locked_{slug}"), &format!(", pk: {pk_param}, expected_version: i64"), ", pk, expected_version", "u64", enable_otel, out); }
            else { emit_mysql_pool_wrapper(&format!("destroy_record_locked_{slug}"), &format!(", pk: {pk_param}, expected_version: i64"), ", pk, expected_version", "u64", enable_otel, out); }
        }
    }
    emit_reset_counters(R2Adapter::Mysql, ir, None, enable_otel, out);
    emit_mysql_nested_writers(ir, out);
}

fn emit_mysql_insert_exec(tbl: &str, model: &ModelSpec, cols: &[&RecordFieldSpec], slug: &str, exec_ref: &str, ind: &str, out: &mut String) {
    if cols.is_empty() {
        let sql = rust_str_lit(&format!("INSERT INTO {tbl} () VALUES ()"));
        let _ = writeln!(out, "{ind}let done = ::sqlx::query({sql}).execute({exec_ref}).await.map_err(|e| format!(\"insert_record `{slug}`: {{e}}\"))?;");
        return;
    }
    let names: Vec<&str> = cols.iter().map(|f| f.name.as_str()).collect();
    let qms: Vec<&str> = vec!["?"; cols.len()];
    let sql = rust_str_lit(&format!("INSERT INTO {tbl} ({}) VALUES ({})", names.join(", "), qms.join(", ")));
    let _ = write!(out, "{ind}let q = ::sqlx::query({sql})");
    for f in cols {
        let rf = rust_field_ident(&f.name);
        let be = if col_has_write_crypto(model, &f.name) {
            if f.optional { format!("__enc_{rf}.as_deref()") } else { format!("__enc_{rf}.as_str()") }
        } else { sqlx_bind_expr(f, "rec") };
        let _ = write!(out, ".bind({be})");
    }
    let _ = writeln!(out, ";\n{ind}let done = q.execute({exec_ref}).await.map_err(|e| format!(\"insert_record `{slug}`: {{e}}\"))?;");
}

/// Emit PostgreSQL `update_dirty_*`, `insert_record_*`, `destroy_record_*`, `destroy_record_locked_*`,
/// `reset_counters_*`, and nested-attribute writers.
pub(crate) fn emit_pg_model_partial_updates(ir: &SqlIr, enable_otel: bool, out: &mut String) {
    for t in collect_targets(ir) {
        let (model, tbl, pk) = (t.m.rust_name(), &t.table.name, &t.pk_col.name);
        let (slug, tracked, pk_rf) = (to_snake(&model), format!("{model}Tracked"), rust_field_ident(pk));
        let (pk_sc, pk_param) = (schema_col_to_scalar(t.pk_col.col_type), pk_param_type(t.pk_col));
        let (pk_rust, pk_cast) = (pk_sc.as_rust(), t.pk_col.col_type.pg_bind_cast(t.pk_col.array_of));
        let is_int_pk = matches!(pk_sc, ScalarType::I64 | ScalarType::I32) && !t.pk_col.nullable;
        let ccs = resolve_counter_caches(t.m, ir);
        let has_cc = !ccs.is_empty();
        let lock_name = t.lock_col.map(|(c, _)| c.name.as_str());
        let dirty_expr = build_dirty_mask_expr(&t, &model);
        let dirty_cols: Vec<(usize, &RecordFieldSpec, &TableColumnSpec)> = t.fields.iter().zip(t.table.columns.iter()).enumerate()
            .filter(|(i, (f, _))| *i < 64 && f.name != *pk && lock_name != Some(f.name.as_str())).map(|(i, (f, c))| (i, f, c)).collect();
        let (tx_sig_open, tx_where, exec_ref) = if has_cc {
            ("conn: &mut ::sqlx::postgres::PgConnection", "", "&mut *conn")
        } else {
            ("exec: E", " where E: ::sqlx::Executor<'e, Database = ::sqlx::Postgres>", "exec")
        };
        let tx_gen = if has_cc { "" } else { "<'e, E>" };
        if dirty_cols.is_empty() {
            let _ = writeln!(out, "#[allow(dead_code)]\npub async fn update_dirty_{slug}_on_tx{tx_gen}(_{tx_sig_open}, _tracked: &{tracked}) -> Result<u64, String>{tx_where} {{ Ok(0) }}\n");
            let _ = writeln!(out, "#[allow(dead_code)]\npub async fn update_dirty_{slug}(_handle: &DbHandle, _tracked: &{tracked}) -> Result<u64, String> {{ guard_write_role(current_db_role())?; Ok(0) }}\n");
        } else {
            let _ = writeln!(out, "#[allow(dead_code)]\npub async fn update_dirty_{slug}_on_tx{tx_gen}({tx_sig_open}, tracked: &{tracked}) -> Result<u64, String>{tx_where} {{\n    let dirty = {dirty_expr};\n    if dirty == 0 {{ return Ok(0); }}\n    let mut sets: Vec<String> = Vec::new();\n    let mut idx = 1usize;");
            for (_, f, c) in &dirty_cols {
                let (cname, cast) = (dirty_const_name(&f.name), c.col_type.pg_bind_cast(c.array_of));
                let _ = writeln!(out, "    if (dirty & {model}::{cname}) != 0 {{ sets.push(format!(\"{} = ${{idx}}{cast}\")); idx += 1; }}", f.name);
            }
            let _ = writeln!(out, "    if sets.is_empty() {{ return Ok(0); }}");
            if let Some((lc, _)) = t.lock_col {
                let (lcol, lcast) = (&lc.name, lc.col_type.pg_bind_cast(lc.array_of));
                let set_lit = rust_str_lit(&format!("{lcol} = COALESCE({lcol}, 0) + 1"));
                let _ = writeln!(out, "    let expected_ver: i64 = tracked.lock_version_value().unwrap_or(0);\n    sets.push({set_lit}.to_string());\n    let idx_ver = idx + 1;\n    let sql = format!(\"UPDATE {tbl} SET {{}} WHERE {pk} = ${{idx}}{pk_cast} AND {lcol} = ${{idx_ver}}{lcast}\", sets.join(\", \"));");
            } else {
                let _ = writeln!(out, "    let sql = format!(\"UPDATE {tbl} SET {{}} WHERE {pk} = ${{idx}}{pk_cast}\", sets.join(\", \"));");
            }
            let pg_dirty_fields: Vec<(usize, &RecordFieldSpec)> = dirty_cols.iter().map(|(i, f, _)| (*i, *f)).collect();
            emit_partial_dirty_pre_encrypts(t.m, &pg_dirty_fields, &model, "    ", out);
            let _ = writeln!(out, "    let mut q = ::sqlx::query(::sqlx::AssertSqlSafe(sql));");
            for (_, f, _) in &dirty_cols {
                let (cname, rf) = (dirty_const_name(&f.name), rust_field_ident(&f.name));
                let be = if col_has_write_crypto(t.m, &f.name) {
                    if f.optional { format!("__enc_{rf}.as_deref()") } else { format!("__enc_{rf}.as_deref().unwrap_or(\"\")") }
                } else { sqlx_bind_expr(f, "tracked.record") };
                let _ = writeln!(out, "    if (dirty & {model}::{cname}) != 0 {{ q = q.bind({be}); }}");
            }
            let _ = writeln!(out, "    q = q.bind({});", sqlx_bind_expr(&t.fields[t.pk_idx], "tracked.record"));
            if let Some((lc, _)) = t.lock_col {
                let lbind = if schema_col_to_scalar(lc.col_type) == ScalarType::I32 { "expected_ver as i32" } else { "expected_ver" };
                let pk_id = pk_i64_expr(t.pk_col, &format!("tracked.record.{pk_rf}"));
                let _ = writeln!(out, "    q = q.bind({lbind});\n    let done = q.execute({exec_ref}).await.map_err(|e| format!(\"update_dirty `{slug}`: {{e}}\"))?;\n    let n = done.rows_affected();\n    if n == 0 {{ return Err(format!(\"__r2r_stale_object:{{}}:{{expected_ver}}\", {pk_id})); }}");
            } else {
                let _ = writeln!(out, "    let done = q.execute({exec_ref}).await.map_err(|e| format!(\"update_dirty `{slug}`: {{e}}\"))?;\n    let n = done.rows_affected();");
            }
            if has_cc { let _ = writeln!(out, "    if n > 0 {{"); emit_cc_after_update(R2Adapter::Pg, &ccs, None, "        ", out); let _ = writeln!(out, "    }}"); }
            let _ = writeln!(out, "    Ok(n)\n}}\n");
            let _ = writeln!(out, "#[allow(dead_code)]\npub async fn update_dirty_{slug}(handle: &DbHandle, tracked: &{tracked}) -> Result<u64, String> {{\n    guard_write_role(current_db_role())?;\n    if ({dirty_expr}) == 0 {{ return Ok(0); }}");
            emit_otel_async_open(out, "u64", enable_otel);
            if has_cc { let _ = writeln!(out, "    let mut tx = handle.begin_tx().await?;\n    let n = update_dirty_{slug}_on_tx(&mut *tx, tracked).await?;\n    tx.commit().await.map_err(|e| format!(\"update_dirty `{slug}` commit: {{e}}\"))?;\n    Ok(n)"); }
            else { let _ = writeln!(out, "    update_dirty_{slug}_on_tx(handle.write_pool(), tracked).await"); }
            emit_otel_async_close(out, "postgresql", &format!("update_dirty_{slug}"), enable_otel);
            let _ = writeln!(out, "}}\n");
        }
        let all_cols: Vec<(&RecordFieldSpec, &TableColumnSpec)> = t.fields.iter().zip(t.table.columns.iter()).collect();
        let non_pk_cols: Vec<(&RecordFieldSpec, &TableColumnSpec)> = all_cols.iter().copied().filter(|(f, _)| f.name != *pk).collect();
        let _ = writeln!(out, "#[allow(dead_code)]\npub async fn insert_record_{slug}_on_tx{tx_gen}({tx_sig_open}, rec: &{model}) -> Result<{pk_rust}, String>{tx_where} {{");
        emit_partial_insert_pre_encrypts(t.m, &t.fields, "    ", out);
        if is_int_pk {
            let _ = writeln!(out, "    let __out_id = if rec.{pk_rf} == 0 {{");
            emit_pg_insert_query(tbl, t.m, &non_pk_cols, Some(pk), "        ", out);
            let _ = writeln!(out, "        let row = q.fetch_one({exec_ref}).await.map_err(|e| format!(\"insert_record `{slug}`: {{e}}\"))?;\n        ::sqlx::Row::try_get::<{pk_rust}, _>(&row, 0usize).map_err(|e| format!(\"insert_record `{slug}` decode: {{e}}\"))?\n    }} else {{");
            emit_pg_insert_query(tbl, t.m, &all_cols, None, "        ", out);
            let _ = writeln!(out, "        let _ = q.execute({exec_ref}).await.map_err(|e| format!(\"insert_record `{slug}`: {{e}}\"))?;\n        rec.{pk_rf}\n    }};");
        } else {
            emit_pg_insert_query(tbl, t.m, &all_cols, None, "    ", out);
            let _ = writeln!(out, "    let _ = q.execute({exec_ref}).await.map_err(|e| format!(\"insert_record `{slug}`: {{e}}\"))?;\n    let __out_id = {};", pk_return_expr(t.pk_col, &pk_rf));
        }
        if has_cc { emit_cc_after_insert(R2Adapter::Pg, &ccs, None, "    ", out); }
        let _ = writeln!(out, "    Ok(__out_id)\n}}\n");
        if has_cc { emit_sqlx_tx_wrapper("postgresql", &format!("insert_record_{slug}"), &format!(", rec: &{model}"), ", rec", pk_rust, enable_otel, out); }
        else { emit_pg_pool_wrapper(&format!("insert_record_{slug}"), &format!(", rec: &{model}"), ", rec", pk_rust, enable_otel, out); }
        let del_sql = rust_str_lit(&format!("DELETE FROM {tbl} WHERE {pk} = $1{pk_cast}"));
        let _ = writeln!(out, "#[allow(dead_code)]\npub async fn destroy_record_{slug}_on_tx{tx_gen}({tx_sig_open}, pk: {pk_param}) -> Result<u64, String>{tx_where} {{");
        if has_cc { emit_cc_before_destroy(R2Adapter::Pg, tbl, pk, pk_cast, &ccs, "    ", out); }
        let _ = writeln!(out, "    let done = ::sqlx::query({del_sql}).bind(pk).execute({exec_ref}).await.map_err(|e| format!(\"destroy_record `{slug}`: {{e}}\"))?;\n    let n = done.rows_affected();");
        if has_cc { let _ = writeln!(out, "    if n > 0 {{"); emit_cc_after_destroy(R2Adapter::Pg, &ccs, None, "        ", out); let _ = writeln!(out, "    }}"); }
        let _ = writeln!(out, "    Ok(n)\n}}\n");
        if has_cc { emit_sqlx_tx_wrapper("postgresql", &format!("destroy_record_{slug}"), &format!(", pk: {pk_param}"), ", pk", "u64", enable_otel, out); }
        else { emit_pg_pool_wrapper(&format!("destroy_record_{slug}"), &format!(", pk: {pk_param}"), ", pk", "u64", enable_otel, out); }
        if let Some((lc, _)) = t.lock_col {
            let lcast = lc.col_type.pg_bind_cast(lc.array_of);
            let ldel_sql = rust_str_lit(&format!("DELETE FROM {tbl} WHERE {pk} = $1{pk_cast} AND {} = $2{lcast}", lc.name));
            let lbind = if schema_col_to_scalar(lc.col_type) == ScalarType::I32 { "expected_version as i32" } else { "expected_version" };
            let pk_id = pk_i64_expr(t.pk_col, "pk");
            let _ = writeln!(out, "#[allow(dead_code)]\npub async fn destroy_record_locked_{slug}_on_tx{tx_gen}({tx_sig_open}, pk: {pk_param}, expected_version: i64) -> Result<u64, String>{tx_where} {{");
            if has_cc { emit_cc_before_destroy(R2Adapter::Pg, tbl, pk, pk_cast, &ccs, "    ", out); }
            let _ = writeln!(out, "    let done = ::sqlx::query({ldel_sql}).bind(pk).bind({lbind}).execute({exec_ref}).await.map_err(|e| format!(\"destroy_record_locked `{slug}`: {{e}}\"))?;\n    let n = done.rows_affected();\n    if n == 0 {{ return Err(format!(\"__r2r_stale_object:{{}}:{{expected_version}}\", {pk_id})); }}");
            if has_cc { emit_cc_after_destroy(R2Adapter::Pg, &ccs, None, "    ", out); }
            let _ = writeln!(out, "    Ok(n)\n}}\n");
            if has_cc { emit_sqlx_tx_wrapper("postgresql", &format!("destroy_record_locked_{slug}"), &format!(", pk: {pk_param}, expected_version: i64"), ", pk, expected_version", "u64", enable_otel, out); }
            else { emit_pg_pool_wrapper(&format!("destroy_record_locked_{slug}"), &format!(", pk: {pk_param}, expected_version: i64"), ", pk, expected_version", "u64", enable_otel, out); }
        }
    }
    emit_reset_counters(R2Adapter::Pg, ir, None, enable_otel, out);
    emit_pg_nested_writers(ir, out);
}

fn emit_pg_insert_query(tbl: &str, model: &ModelSpec, cols: &[(&RecordFieldSpec, &TableColumnSpec)], returning_pk: Option<&str>, ind: &str, out: &mut String) {
    let ret = returning_pk.map(|p| format!(" RETURNING {p}")).unwrap_or_default();
    if cols.is_empty() {
        let sql = rust_str_lit(&format!("INSERT INTO {tbl} DEFAULT VALUES{ret}"));
        let _ = writeln!(out, "{ind}let q = ::sqlx::query({sql});");
        return;
    }
    let names: Vec<&str> = cols.iter().map(|(f, _)| f.name.as_str()).collect();
    let placeholders: Vec<String> = cols.iter().enumerate().map(|(i, (_, c))| format!("${}{}", i + 1, c.col_type.pg_bind_cast(c.array_of))).collect();
    let sql = rust_str_lit(&format!("INSERT INTO {tbl} ({}) VALUES ({}){ret}", names.join(", "), placeholders.join(", ")));
    let _ = write!(out, "{ind}let q = ::sqlx::query({sql})");
    for (f, _) in cols {
        let rf = rust_field_ident(&f.name);
        let be = if col_has_write_crypto(model, &f.name) {
            if f.optional { format!("__enc_{rf}.as_deref()") } else { format!("__enc_{rf}.as_str()") }
        } else { sqlx_bind_expr(f, "rec") };
        let _ = write!(out, ".bind({be})");
    }
    let _ = writeln!(out, ";");
}
