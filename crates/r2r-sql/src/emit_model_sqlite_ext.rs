use crate::emit::{emit_otel_sync_close, emit_otel_sync_open, rust_str_lit, to_snake};
use crate::emit_model_sql::{ModelParamSpec, ModelQueryPlan};
use crate::emit_model_sqlite::bind_exprs_from_plan;
use crate::emit_stream::emit_sqlite_tuple_bind_exprs;
use crate::model::{DestroyStep, ModelQueryKind};
use std::fmt::Write as _;

/// Emit SQLite `*_on_conn` and `pub async fn` bodies for extended read and write `ModelQueryKind`s.
pub(crate) fn emit_sqlite_ext_model_fn(
    p: &ModelQueryPlan,
    prim_c: &str,
    params_sig: &str,
    params_arg: &str,
    args: &[ModelParamSpec],
    enable_otel: bool,
    out: &mut String,
) {
    let fn_name = &p.spec.fn_name;
    let exprs = bind_exprs_from_plan(args, &p.primary_sql.sqlite_order, &[]);
    match &p.spec.kind {
        ModelQueryKind::Exists { .. } => {
            let _ = writeln!(out, "#[allow(dead_code)]");
            let _ = writeln!(out, "pub fn {fn_name}_on_conn(conn: &::rusqlite::Connection{params_sig}) -> Result<bool, String> {{");
            let _ = writeln!(out, "    let mut stmt = conn.prepare_cached({prim_c}).map_err(|e| format!(\"prepare `{fn_name}`: {{e}}\"))?;");
            emit_sqlite_tuple_bind_exprs(&exprs, "    ", out);
            let _ = writeln!(out, "    let v = stmt.query_row(bound, |row| row.get::<_, i64>(0)).map_err(|e| format!(\"query `{fn_name}`: {{e}}\"))?;");
            let _ = writeln!(out, "    Ok(v != 0)");
            let _ = writeln!(out, "}}");
            let _ = writeln!(out);
            emit_sqlite_async_wrapper(fn_name, params_sig, params_arg, "bool", "lock_reader", enable_otel, out);
        }
        ModelQueryKind::First { bang, .. } => {
            let model = &p.spec.model;
            let dec_fn = format!("decode_model_{}", to_snake(model));
            let ret_ty = if *bang { model.clone() } else { format!("Option<{model}>") };
            let _ = writeln!(out, "#[allow(dead_code)]");
            let _ = writeln!(out, "pub fn {fn_name}_on_conn(conn: &::rusqlite::Connection{params_sig}) -> Result<{ret_ty}, String> {{");
            let _ = writeln!(out, "    let mut stmt = conn.prepare_cached({prim_c}).map_err(|e| format!(\"prepare `{fn_name}`: {{e}}\"))?;");
            emit_sqlite_tuple_bind_exprs(&exprs, "    ", out);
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
            emit_sqlite_async_wrapper(fn_name, params_sig, params_arg, &ret_ty, "lock_reader", enable_otel, out);
        }
        ModelQueryKind::Pick { .. } => {
            let rf = p.scalar_field.as_ref().expect("pick scalar field");
            let col_ty = rf.rust_type();
            let ret_ty = format!("Option<{}>", rf.ty.as_rust());
            let _ = writeln!(out, "#[allow(dead_code)]");
            let _ = writeln!(out, "pub fn {fn_name}_on_conn(conn: &::rusqlite::Connection{params_sig}) -> Result<{ret_ty}, String> {{");
            let _ = writeln!(out, "    let mut stmt = conn.prepare_cached({prim_c}).map_err(|e| format!(\"prepare `{fn_name}`: {{e}}\"))?;");
            emit_sqlite_tuple_bind_exprs(&exprs, "    ", out);
            let _ = writeln!(out, "    match stmt.query_row(bound, |row| row.get::<_, {col_ty}>(0)) {{");
            if rf.optional {
                let _ = writeln!(out, "        Ok(v) => Ok(v),");
            } else {
                let _ = writeln!(out, "        Ok(v) => Ok(Some(v)),");
            }
            let _ = writeln!(out, "        Err(::rusqlite::Error::QueryReturnedNoRows) => Ok(None),");
            let _ = writeln!(out, "        Err(e) => Err(format!(\"query `{fn_name}`: {{e}}\")),");
            let _ = writeln!(out, "    }}");
            let _ = writeln!(out, "}}");
            let _ = writeln!(out);
            emit_sqlite_async_wrapper(fn_name, params_sig, params_arg, &ret_ty, "lock_reader", enable_otel, out);
        }
        ModelQueryKind::Pluck { .. } => {
            let col_ty = p.scalar_field.as_ref().expect("pluck scalar field").rust_type();
            let ret_ty = format!("Vec<{col_ty}>");
            let _ = writeln!(out, "#[allow(dead_code)]");
            let _ = writeln!(out, "pub fn {fn_name}_on_conn(conn: &::rusqlite::Connection{params_sig}) -> Result<{ret_ty}, String> {{");
            let _ = writeln!(out, "    let mut stmt = conn.prepare_cached({prim_c}).map_err(|e| format!(\"prepare `{fn_name}`: {{e}}\"))?;");
            emit_sqlite_tuple_bind_exprs(&exprs, "    ", out);
            let _ = writeln!(out, "    let rows = stmt.query_map(bound, |row| row.get::<_, {col_ty}>(0)).map_err(|e| format!(\"query `{fn_name}`: {{e}}\"))?;");
            let _ = writeln!(out, "    let mut out = Vec::new();");
            let _ = writeln!(out, "    for item in rows {{ out.push(item.map_err(|e| format!(\"query `{fn_name}` row: {{e}}\"))?); }}");
            let _ = writeln!(out, "    Ok(out)");
            let _ = writeln!(out, "}}");
            let _ = writeln!(out);
            emit_sqlite_async_wrapper(fn_name, params_sig, params_arg, &ret_ty, "lock_reader", enable_otel, out);
        }
        ModelQueryKind::Aggregate { .. } => {
            let agg_ty = p.aggregate_ty.expect("aggregate scalar type").as_rust();
            let ret_ty = format!("Option<{agg_ty}>");
            let _ = writeln!(out, "#[allow(dead_code)]");
            let _ = writeln!(out, "pub fn {fn_name}_on_conn(conn: &::rusqlite::Connection{params_sig}) -> Result<{ret_ty}, String> {{");
            let _ = writeln!(out, "    let mut stmt = conn.prepare_cached({prim_c}).map_err(|e| format!(\"prepare `{fn_name}`: {{e}}\"))?;");
            emit_sqlite_tuple_bind_exprs(&exprs, "    ", out);
            let _ = writeln!(out, "    stmt.query_row(bound, |row| row.get::<_, Option<{agg_ty}>>(0)).map_err(|e| format!(\"query `{fn_name}`: {{e}}\"))");
            let _ = writeln!(out, "}}");
            let _ = writeln!(out);
            emit_sqlite_async_wrapper(fn_name, params_sig, params_arg, &ret_ty, "lock_reader", enable_otel, out);
        }
        ModelQueryKind::Insert { returning_col, on_duplicate_skip, .. } => {
            let ret_ty = match (&p.scalar_field, returning_col.is_some(), *on_duplicate_skip) {
                (Some(rf), true, true) => format!("Option<{}>", rf.ty.as_rust()),
                (Some(rf), true, false) => rf.rust_type(),
                _ => "u64".to_string(),
            };
            let _ = writeln!(out, "#[allow(dead_code)]");
            let _ = writeln!(out, "pub fn {fn_name}_on_conn(conn: &::rusqlite::Connection{params_sig}) -> Result<{ret_ty}, String> {{");
            let _ = writeln!(out, "    let mut stmt = conn.prepare_cached({prim_c}).map_err(|e| format!(\"prepare `{fn_name}`: {{e}}\"))?;");
            emit_sqlite_tuple_bind_exprs(&exprs, "    ", out);
            if let (Some(rf), true) = (&p.scalar_field, returning_col.is_some()) {
                let col_ty = rf.rust_type();
                if *on_duplicate_skip {
                    let _ = writeln!(out, "    match stmt.query_row(bound, |row| row.get::<_, {col_ty}>(0)) {{");
                    if rf.optional {
                        let _ = writeln!(out, "        Ok(v) => Ok(v),");
                    } else {
                        let _ = writeln!(out, "        Ok(v) => Ok(Some(v)),");
                    }
                    let _ = writeln!(out, "        Err(::rusqlite::Error::QueryReturnedNoRows) => Ok(None),");
                    let _ = writeln!(out, "        Err(e) => Err(format!(\"insert `{fn_name}`: {{e}}\")),");
                    let _ = writeln!(out, "    }}");
                } else {
                    let _ = writeln!(out, "    stmt.query_row(bound, |row| row.get::<_, {col_ty}>(0)).map_err(|e| format!(\"insert `{fn_name}`: {{e}}\"))");
                }
            } else {
                let _ = writeln!(out, "    stmt.execute(bound).map(|n| n as u64).map_err(|e| format!(\"insert `{fn_name}`: {{e}}\"))");
            }
            let _ = writeln!(out, "}}");
            let _ = writeln!(out);
            emit_sqlite_async_wrapper(fn_name, params_sig, params_arg, &ret_ty, "lock_writer", enable_otel, out);
        }
        ModelQueryKind::InsertFrom { .. } | ModelQueryKind::UpdateAll { .. } | ModelQueryKind::DeleteAll { .. } => {
            let _ = writeln!(out, "#[allow(dead_code)]");
            let _ = writeln!(out, "pub fn {fn_name}_on_conn(conn: &::rusqlite::Connection{params_sig}) -> Result<u64, String> {{");
            let _ = writeln!(out, "    let mut stmt = conn.prepare_cached({prim_c}).map_err(|e| format!(\"prepare `{fn_name}`: {{e}}\"))?;");
            emit_sqlite_tuple_bind_exprs(&exprs, "    ", out);
            let _ = writeln!(out, "    stmt.execute(bound).map(|n| n as u64).map_err(|e| format!(\"execute `{fn_name}`: {{e}}\"))");
            let _ = writeln!(out, "}}");
            let _ = writeln!(out);
            emit_sqlite_async_wrapper(fn_name, params_sig, params_arg, "u64", "lock_writer", enable_otel, out);
        }
        ModelQueryKind::Destroy => {
            let _ = writeln!(out, "#[allow(dead_code)]");
            let _ = writeln!(out, "pub fn {fn_name}_on_conn(conn: &::rusqlite::Connection{params_sig}) -> Result<u64, String> {{");
            for (step, s) in p.destroy_steps.iter().zip(p.extra_sqls.iter()) {
                let step_c = format!("{}_SQLITE", s.const_name);
                let step_exprs = bind_exprs_from_plan(args, &s.sqlite_order, &[]);
                match step {
                    DestroyStep::RestrictCheck { assoc_name, .. }
                    | DestroyStep::CascadeSubqueryRestrict { assoc_name, .. } => {
                        let err_msg = rust_str_lit(&format!("cannot delete `{}` because dependent `{assoc_name}` exist", p.spec.model));
                        let _ = writeln!(out, "    {{");
                        let _ = writeln!(out, "        let mut rstmt = conn.prepare_cached({step_c}).map_err(|e| format!(\"prepare `{fn_name}` restrict: {{e}}\"))?;");
                        emit_sqlite_tuple_bind_exprs(&step_exprs, "        ", out);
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
                        emit_sqlite_tuple_bind_exprs(&step_exprs, "        ", out);
                        let _ = writeln!(out, "        cstmt.execute(bound).map_err(|e| format!(\"execute `{fn_name}` cascade: {{e}}\"))?;");
                        let _ = writeln!(out, "    }}");
                    }
                }
            }
            let _ = writeln!(out, "    let mut stmt = conn.prepare_cached({prim_c}).map_err(|e| format!(\"prepare `{fn_name}`: {{e}}\"))?;");
            emit_sqlite_tuple_bind_exprs(&exprs, "    ", out);
            let _ = writeln!(out, "    stmt.execute(bound).map(|n| n as u64).map_err(|e| format!(\"destroy `{fn_name}`: {{e}}\"))");
            let _ = writeln!(out, "}}");
            let _ = writeln!(out);
            let _ = writeln!(out, "pub async fn {fn_name}(handle: &DbHandle{params_sig}) -> Result<u64, String> {{");
            emit_otel_sync_open(out, "u64", enable_otel);
            let _ = writeln!(out, "    handle.with_tx(|conn| {fn_name}_on_conn(conn{params_arg}))");
            emit_otel_sync_close(out, fn_name, enable_otel);
            let _ = writeln!(out, "}}");
            let _ = writeln!(out);
        }
        _ => {}
    }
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
    let _ = writeln!(out, "pub async fn {fn_name}(handle: &DbHandle{params_sig}) -> Result<{ret_ty}, String> {{");
    emit_otel_sync_open(out, ret_ty, enable_otel);
    let _ = writeln!(out, "    let conn = handle.{lock_fn}()?;");
    let _ = writeln!(out, "    {fn_name}_on_conn(&conn{params_arg})");
    emit_otel_sync_close(out, fn_name, enable_otel);
    let _ = writeln!(out, "}}");
    let _ = writeln!(out);
}
