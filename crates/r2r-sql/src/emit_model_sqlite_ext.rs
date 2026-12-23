use crate::emit::{emit_otel_sync_close, emit_otel_sync_open, rust_str_lit, to_snake};
use crate::emit_model_sql::{ModelParamSpec, ModelQueryPlan};
use crate::emit_model_encrypts::{emit_sqlite_plan_bind, plan_encrypts_for, scalar_decrypt_expr};
use crate::emit_sqlite_cache::SqliteCachePlan;
use crate::emit_sqlite_rt::emit_sqlite_cached_async_fn;
use crate::model::{DestroyStep, ModelQueryKind};
use std::fmt::Write as _;

/// Emit SQLite `*_on_conn` and `pub async fn` bodies for extended read and write `ModelQueryKind`s.
#[allow(clippy::too_many_arguments)]
pub(crate) fn emit_sqlite_ext_model_fn(
    p: &ModelQueryPlan,
    prim_c: &str,
    params_sig: &str,
    params_arg: &str,
    args: &[ModelParamSpec],
    cache_plan: &SqliteCachePlan,
    has_read_replica: bool,
    enable_otel: bool,
    out: &mut String,
) {
    let fn_name = &p.spec.fn_name;
    let wmask = cache_plan.model_write_masks.get(fn_name).copied().unwrap_or(u64::MAX);
    match &p.spec.kind {
        ModelQueryKind::Exists { .. } => {
            let _ = writeln!(out, "#[allow(dead_code)]");
            let _ = writeln!(out, "pub fn {fn_name}_on_conn(conn: &::rusqlite::Connection{params_sig}) -> Result<bool, String> {{");
            let _ = writeln!(out, "    let mut stmt = conn.prepare_cached({prim_c}).map_err(|e| format!(\"prepare `{fn_name}`: {{e}}\"))?;");
            emit_sqlite_plan_bind(args, &p.primary_sql.sqlite_order, &[], "    ", out);
            let _ = writeln!(out, "    let v = stmt.query_row(bound, |row| row.get::<_, i64>(0)).map_err(|e| format!(\"query `{fn_name}`: {{e}}\"))?;");
            let _ = writeln!(out, "    Ok(v != 0)");
            let _ = writeln!(out, "}}");
            let _ = writeln!(out);
            if let Some(cp) = cache_plan.cached_model_queries.get(fn_name) {
                emit_sqlite_cached_async_fn(fn_name, params_sig, params_arg, cp, has_read_replica, enable_otel, out);
            } else {
                emit_sqlite_read_wrapper(fn_name, params_sig, params_arg, "bool", has_read_replica, enable_otel, out);
            }
        }
        ModelQueryKind::First { bang, .. } => {
            let model = &p.spec.model;
            let dec_fn = format!("decode_model_{}", to_snake(model));
            let ret_ty = if *bang { model.clone() } else { format!("Option<{model}>") };
            let _ = writeln!(out, "#[allow(dead_code)]");
            let _ = writeln!(out, "pub fn {fn_name}_on_conn(conn: &::rusqlite::Connection{params_sig}) -> Result<{ret_ty}, String> {{");
            let _ = writeln!(out, "    let mut stmt = conn.prepare_cached({prim_c}).map_err(|e| format!(\"prepare `{fn_name}`: {{e}}\"))?;");
            emit_sqlite_plan_bind(args, &p.primary_sql.sqlite_order, &[], "    ", out);
            let _ = writeln!(out, "    match stmt.query_row(bound, {dec_fn}) {{");
            if *bang {
                let _ = writeln!(out, "        Ok(v) => Ok(v),");
                let _ = writeln!(out, "        Err(::rusqlite::Error::QueryReturnedNoRows) => Err({}.to_string()),", rust_str_lit(&format!("model `{model}` not found")));
            } else {
                let _ = writeln!(out, "        Ok(v) => Ok(Some(v)),");
                let _ = writeln!(out, "        Err(::rusqlite::Error::QueryReturnedNoRows) => Ok(None),");
            }
            let _ = writeln!(out, "        Err(e) => Err(format!(\"query `{fn_name}`: {{e}}\")),");
            let _ = writeln!(out, "    }}");
            let _ = writeln!(out, "}}");
            let _ = writeln!(out);
            emit_sqlite_read_wrapper(fn_name, params_sig, params_arg, &ret_ty, has_read_replica, enable_otel, out);
        }
        ModelQueryKind::Pick { .. } => {
            let rf = p.scalar_field.as_ref().expect("pick scalar field");
            let col_ty = rf.rust_type();
            let ret_ty = format!("Option<{}>", rf.ty.as_rust());
            let _ = writeln!(out, "#[allow(dead_code)]");
            let _ = writeln!(out, "pub fn {fn_name}_on_conn(conn: &::rusqlite::Connection{params_sig}) -> Result<{ret_ty}, String> {{");
            let _ = writeln!(out, "    let mut stmt = conn.prepare_cached({prim_c}).map_err(|e| format!(\"prepare `{fn_name}`: {{e}}\"))?;");
            emit_sqlite_plan_bind(args, &p.primary_sql.sqlite_order, &[], "    ", out);
            let _ = writeln!(out, "    match stmt.query_row(bound, |row| row.get::<_, {col_ty}>(0)) {{");
            if let Some(spec) = plan_encrypts_for(p, &rf.name) {
                let dec = scalar_decrypt_expr(&p.model_table, spec, &rf.name, rf.optional, "v");
                if rf.optional { let _ = writeln!(out, "        Ok(v) => Ok({dec}?),"); }
                else { let _ = writeln!(out, "        Ok(v) => Ok(Some({dec}?)),"); }
            } else if rf.optional {
                let _ = writeln!(out, "        Ok(v) => Ok(v),");
            } else {
                let _ = writeln!(out, "        Ok(v) => Ok(Some(v)),");
            }
            let _ = writeln!(out, "        Err(::rusqlite::Error::QueryReturnedNoRows) => Ok(None),");
            let _ = writeln!(out, "        Err(e) => Err(format!(\"query `{fn_name}`: {{e}}\")),");
            let _ = writeln!(out, "    }}");
            let _ = writeln!(out, "}}");
            let _ = writeln!(out);
            emit_sqlite_read_wrapper(fn_name, params_sig, params_arg, &ret_ty, has_read_replica, enable_otel, out);
        }
        ModelQueryKind::Pluck { .. } => {
            let col_ty = p.scalar_field.as_ref().expect("pluck scalar field").rust_type();
            let ret_ty = format!("Vec<{col_ty}>");
            let _ = writeln!(out, "#[allow(dead_code)]");
            let _ = writeln!(out, "pub fn {fn_name}_on_conn(conn: &::rusqlite::Connection{params_sig}) -> Result<{ret_ty}, String> {{");
            let rf = p.scalar_field.as_ref().expect("pluck scalar field");
            let _ = writeln!(out, "    let mut stmt = conn.prepare_cached({prim_c}).map_err(|e| format!(\"prepare `{fn_name}`: {{e}}\"))?;");
            emit_sqlite_plan_bind(args, &p.primary_sql.sqlite_order, &[], "    ", out);
            let _ = writeln!(out, "    let rows = stmt.query_map(bound, |row| row.get::<_, {col_ty}>(0)).map_err(|e| format!(\"query `{fn_name}`: {{e}}\"))?;");
            let _ = writeln!(out, "    let mut out = Vec::new();");
            if let Some(spec) = plan_encrypts_for(p, &rf.name) {
                let dec = scalar_decrypt_expr(&p.model_table, spec, &rf.name, rf.optional, "raw");
                let _ = writeln!(out, "    for item in rows {{ let raw = item.map_err(|e| format!(\"query `{fn_name}` row: {{e}}\"))?; out.push({dec}?); }}");
            } else {
                let _ = writeln!(out, "    for item in rows {{ out.push(item.map_err(|e| format!(\"query `{fn_name}` row: {{e}}\"))?); }}");
            }
            let _ = writeln!(out, "    Ok(out)");
            let _ = writeln!(out, "}}");
            let _ = writeln!(out);
            emit_sqlite_read_wrapper(fn_name, params_sig, params_arg, &ret_ty, has_read_replica, enable_otel, out);
        }
        ModelQueryKind::Aggregate { .. } => {
            let agg_ty = p.aggregate_ty.expect("aggregate scalar type").as_rust();
            let ret_ty = format!("Option<{agg_ty}>");
            let _ = writeln!(out, "#[allow(dead_code)]");
            let _ = writeln!(out, "pub fn {fn_name}_on_conn(conn: &::rusqlite::Connection{params_sig}) -> Result<{ret_ty}, String> {{");
            let _ = writeln!(out, "    let mut stmt = conn.prepare_cached({prim_c}).map_err(|e| format!(\"prepare `{fn_name}`: {{e}}\"))?;");
            emit_sqlite_plan_bind(args, &p.primary_sql.sqlite_order, &[], "    ", out);
            let _ = writeln!(out, "    stmt.query_row(bound, |row| row.get::<_, Option<{agg_ty}>>(0)).map_err(|e| format!(\"query `{fn_name}`: {{e}}\"))");
            let _ = writeln!(out, "}}");
            let _ = writeln!(out);
            emit_sqlite_read_wrapper(fn_name, params_sig, params_arg, &ret_ty, has_read_replica, enable_otel, out);
        }
        ModelQueryKind::Insert { returning_col, on_duplicate_skip, .. } => {
            let ret_ty = match (&p.scalar_field, returning_col.is_some(), *on_duplicate_skip) {
                (Some(rf), true, true) => format!("Option<{}>", rf.ty.as_rust()),
                (Some(rf), true, false) => rf.rust_type(),
                _ => "u64".to_string(),
            };
            let _ = writeln!(out, "#[allow(dead_code)]");
            let _ = writeln!(out, "pub fn {fn_name}_on_conn(conn: &::rusqlite::Connection{params_sig}) -> Result<{ret_ty}, String> {{");
            let _ = writeln!(out, "    db_note_table_write({wmask:#x}u64);");
            let _ = writeln!(out, "    let mut stmt = conn.prepare_cached({prim_c}).map_err(|e| format!(\"prepare `{fn_name}`: {{e}}\"))?;");
            emit_sqlite_plan_bind(args, &p.primary_sql.sqlite_order, &[], "    ", out);
            if let (Some(rf), true) = (&p.scalar_field, returning_col.is_some()) {
                let col_ty = rf.rust_type();
                let _ = writeln!(out, "    let mut rows = stmt.query(bound).map_err(|e| format!(\"insert `{fn_name}`: {{e}}\"))?;");
                let _ = writeln!(out, "    let first = match rows.next().map_err(|e| format!(\"insert `{fn_name}`: {{e}}\"))? {{");
                if let Some(spec) = plan_encrypts_for(p, &rf.name) {
                    let dec = scalar_decrypt_expr(&p.model_table, spec, &rf.name, rf.optional, "raw");
                    let _ = writeln!(out, "        Some(row) => {{ let raw = row.get::<_, {col_ty}>(0).map_err(|e| format!(\"insert `{fn_name}`: {{e}}\"))?; Some({dec}?) }},");
                } else {
                    let _ = writeln!(out, "        Some(row) => Some(row.get::<_, {col_ty}>(0).map_err(|e| format!(\"insert `{fn_name}`: {{e}}\"))?),");
                }
                let _ = writeln!(out, "        None => None,");
                let _ = writeln!(out, "    }};");
                let _ = writeln!(out, "    while rows.next().map_err(|e| format!(\"insert `{fn_name}`: {{e}}\"))?.is_some() {{}}");
                if *on_duplicate_skip {
                    if rf.optional {
                        let _ = writeln!(out, "    Ok(first.flatten())");
                    } else {
                        let _ = writeln!(out, "    Ok(first)");
                    }
                } else {
                    let _ = writeln!(out, "    first.ok_or_else(|| \"insert `{fn_name}`: no rows\".to_string())");
                }
            } else {
                let _ = writeln!(out, "    stmt.execute(bound).map(|n| n as u64).map_err(|e| format!(\"insert `{fn_name}`: {{e}}\"))");
            }
            let _ = writeln!(out, "}}");
            let _ = writeln!(out);
            emit_sqlite_async_wrapper(fn_name, params_sig, params_arg, &ret_ty, "lock_writer", enable_otel, out);
        }
        ModelQueryKind::InsertFrom { .. }
        | ModelQueryKind::UpdateAll { .. }
        | ModelQueryKind::Becomes { .. }
        | ModelQueryKind::DeleteAll { .. } => {
            let _ = writeln!(out, "#[allow(dead_code)]");
            let _ = writeln!(out, "pub fn {fn_name}_on_conn(conn: &::rusqlite::Connection{params_sig}) -> Result<u64, String> {{");
            let _ = writeln!(out, "    db_note_table_write({wmask:#x}u64);");
            let _ = writeln!(out, "    let mut stmt = conn.prepare_cached({prim_c}).map_err(|e| format!(\"prepare `{fn_name}`: {{e}}\"))?;");
            emit_sqlite_plan_bind(args, &p.primary_sql.sqlite_order, &[], "    ", out);
            let _ = writeln!(out, "    stmt.execute(bound).map(|n| n as u64).map_err(|e| format!(\"execute `{fn_name}`: {{e}}\"))");
            let _ = writeln!(out, "}}");
            let _ = writeln!(out);
            emit_sqlite_async_wrapper(fn_name, params_sig, params_arg, "u64", "lock_writer", enable_otel, out);
        }
        ModelQueryKind::Destroy => {
            let _ = writeln!(out, "#[allow(dead_code)]");
            let _ = writeln!(out, "pub fn {fn_name}_on_conn(conn: &::rusqlite::Connection{params_sig}) -> Result<u64, String> {{");
            let _ = writeln!(out, "    db_note_table_write({wmask:#x}u64);");
            for (step, s) in p.destroy_steps.iter().zip(p.extra_sqls.iter()) {
                let step_c = format!("{}_SQLITE", s.const_name);
                match step {
                    DestroyStep::RestrictCheck { assoc_name, .. }
                    | DestroyStep::CascadeSubqueryRestrict { assoc_name, .. } => {
                        let err_msg = rust_str_lit(&format!("cannot delete `{}` because dependent `{assoc_name}` exist", p.spec.model));
                        let _ = writeln!(out, "    {{");
                        let _ = writeln!(out, "        let mut rstmt = conn.prepare_cached({step_c}).map_err(|e| format!(\"prepare `{fn_name}` restrict: {{e}}\"))?;");
                        emit_sqlite_plan_bind(args, &s.sqlite_order, &[], "        ", out);
                        let _ = writeln!(out, "        let blocked = match rstmt.query_row(bound, |row| row.get::<_, i64>(0)) {{");
                        let _ = writeln!(out, "            Ok(_) => true,");
                        let _ = writeln!(out, "            Err(::rusqlite::Error::QueryReturnedNoRows) => false,");
                        let _ = writeln!(out, "            Err(e) => return Err(format!(\"query `{fn_name}` restrict: {{e}}\")),");
                        let _ = writeln!(out, "        }};");
                        let _ = writeln!(out, "        if blocked {{ return Err({err_msg}.to_string()); }}");
                        let _ = writeln!(out, "    }}");
                    }
                    DestroyStep::Nullify { .. }
                    | DestroyStep::CascadeSubqueryNullify { .. }
                    | DestroyStep::DeleteChild { .. }
                    | DestroyStep::CascadeSubqueryDelete { .. } => {
                        let _ = writeln!(out, "    {{");
                        let _ = writeln!(out, "        let mut cstmt = conn.prepare_cached({step_c}).map_err(|e| format!(\"prepare `{fn_name}` cascade: {{e}}\"))?;");
                        emit_sqlite_plan_bind(args, &s.sqlite_order, &[], "        ", out);
                        let _ = writeln!(out, "        cstmt.execute(bound).map_err(|e| format!(\"execute `{fn_name}` cascade: {{e}}\"))?;");
                        let _ = writeln!(out, "    }}");
                    }
                }
            }
            let _ = writeln!(out, "    let mut stmt = conn.prepare_cached({prim_c}).map_err(|e| format!(\"prepare `{fn_name}`: {{e}}\"))?;");
            emit_sqlite_plan_bind(args, &p.primary_sql.sqlite_order, &[], "    ", out);
            let _ = writeln!(out, "    stmt.execute(bound).map(|n| n as u64).map_err(|e| format!(\"destroy `{fn_name}`: {{e}}\"))");
            let _ = writeln!(out, "}}");
            let _ = writeln!(out);
            let _ = writeln!(out, "pub async fn {fn_name}(handle: &DbHandle{params_sig}) -> Result<u64, String> {{");
            let _ = writeln!(out, "    guard_write_role(current_db_role())?;");
            let _ = writeln!(out, "    let _gate = handle.writer_gate.acquire().await;");
            emit_otel_sync_open(out, "u64", enable_otel);
            let _ = writeln!(out, "    handle.with_tx(|conn| {fn_name}_on_conn(conn{params_arg}))");
            emit_otel_sync_close(out, fn_name, enable_otel);
            let _ = writeln!(out, "}}");
            let _ = writeln!(out);
        }
        _ => {}
    }
}

pub(crate) fn emit_sqlite_read_wrapper(
    fn_name: &str,
    params_sig: &str,
    params_arg: &str,
    ret_ty: &str,
    has_read_replica: bool,
    enable_otel: bool,
    out: &mut String,
) {
    let role_expr = if has_read_replica { "current_db_role_or(DbRole::Reading)" } else { "current_db_role()" };
    let _ = writeln!(out, "pub async fn {fn_name}(handle: &DbHandle{params_sig}) -> Result<{ret_ty}, String> {{");
    emit_otel_sync_open(out, ret_ty, enable_otel);
    let _ = writeln!(out, "    let conn = handle.lock_for_read({role_expr})?;");
    let _ = writeln!(out, "    {fn_name}_on_conn(&conn{params_arg})");
    emit_otel_sync_close(out, fn_name, enable_otel);
    let _ = writeln!(out, "}}");
    let _ = writeln!(out);
}

pub(crate) fn emit_sqlite_async_wrapper(
    fn_name: &str,
    params_sig: &str,
    params_arg: &str,
    ret_ty: &str,
    lock_fn: &str,
    enable_otel: bool,
    out: &mut String,
) {
    let is_write = lock_fn == "lock_writer";
    let _ = writeln!(out, "pub async fn {fn_name}(handle: &DbHandle{params_sig}) -> Result<{ret_ty}, String> {{");
    if is_write {
        let _ = writeln!(out, "    guard_write_role(current_db_role())?;");
        let _ = writeln!(out, "    let _gate = handle.writer_gate.acquire().await;");
    }
    emit_otel_sync_open(out, ret_ty, enable_otel);
    if is_write {
        let _ = writeln!(out, "    let conn = handle.lock_writer()?;");
        let _ = writeln!(out, "    DB_WAL_PAGES.with(|p| p.set(0));");
        let _ = writeln!(out, "    db_clear_table_write_mask();");
        let _ = writeln!(out, "    let out = {fn_name}_on_conn(&conn{params_arg});");
        let _ = writeln!(out, "    if out.is_ok() {{ handle.note_write_commit(&conn); }} else {{ DB_WAL_PAGES.with(|p| p.set(0)); db_clear_table_write_mask(); }}");
        let _ = writeln!(out, "    out");
    } else {
        let _ = writeln!(out, "    let conn = handle.lock_for_read(current_db_role())?;");
        let _ = writeln!(out, "    {fn_name}_on_conn(&conn{params_arg})");
    }
    emit_otel_sync_close(out, fn_name, enable_otel);
    let _ = writeln!(out, "}}");
    let _ = writeln!(out);
}
