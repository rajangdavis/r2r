use crate::emit::{emit_otel_async_close, emit_otel_async_open, rust_str_lit, to_snake};
use crate::emit_model_encrypts::{plan_encrypts_for, scalar_decrypt_expr};
use crate::emit_model_postgres::emit_pg_plan_bind;
use crate::emit_model_sql::{ModelParamSpec, ModelQueryPlan};
use crate::model::{DestroyStep, ModelQueryKind};
use r2r_core::types::ScalarType;
use std::fmt::Write as _;

pub(crate) fn pg_scalar_decode(ty: ScalarType, optional: bool, row_var: &str, col_expr: &str) -> String {
    match (ty, optional) {
        (ScalarType::String, false) => format!("pg_get_string({row_var}, {col_expr})"),
        (ScalarType::String, true) => format!("pg_get_opt_string({row_var}, {col_expr})"),
        (ScalarType::Bool, false) => format!("pg_get_bool({row_var}, {col_expr})"),
        (ScalarType::Bool, true) => format!("pg_get_opt_bool({row_var}, {col_expr})"),
        (ScalarType::F64, false) => format!("pg_get_f64({row_var}, {col_expr})"),
        (ScalarType::F64, true) => format!("pg_get_opt_f64({row_var}, {col_expr})"),
        (ScalarType::I64 | ScalarType::I32, false) => format!("::sqlx::Row::try_get::<{}, _>({row_var}, {col_expr})", ty.as_rust()),
        (ScalarType::I64 | ScalarType::I32, true) => format!("::sqlx::Row::try_get::<Option<{}>, _>({row_var}, {col_expr})", ty.as_rust()),
    }
}

/// Emit PostgreSQL `*_on_tx` and `pub async fn` wrappers for extended read/write `ModelQueryKind`s.
pub(crate) fn emit_pg_ext_model_fn(
    p: &ModelQueryPlan,
    prim_c: &str,
    params_sig: &str,
    params_arg: &str,
    args: &[ModelParamSpec],
    has_read_replica: bool,
    enable_otel: bool,
    out: &mut String,
) {
    let fn_name = &p.spec.fn_name;
    match &p.spec.kind {
        ModelQueryKind::Exists { .. } => {
            emit_pg_on_tx_header(fn_name, params_sig, "bool", out);
            emit_pg_plan_bind(prim_c, args, &p.primary_sql.pg_order, &[], out);
            let _ = writeln!(out, "    let row = q.fetch_one(exec).await.map_err(|e| format!(\"query `{fn_name}`: {{e}}\"))?;");
            let _ = writeln!(out, "    pg_get_bool(&row, 0usize).map_err(|e| format!(\"query `{fn_name}` decode: {{e}}\"))");
            let _ = writeln!(out, "}}");
            let _ = writeln!(out);
            emit_pg_read_pool_wrapper(fn_name, params_sig, params_arg, "bool", has_read_replica, enable_otel, out);
        }
        ModelQueryKind::First { bang, .. } => {
            let model = &p.spec.model;
            let dec_fn = format!("decode_model_{}", to_snake(model));
            let ret_ty = if *bang { model.clone() } else { format!("Option<{model}>") };
            emit_pg_on_tx_header(fn_name, params_sig, &ret_ty, out);
            emit_pg_plan_bind(prim_c, args, &p.primary_sql.pg_order, &[], out);
            let _ = writeln!(out, "    match q.fetch_optional(exec).await.map_err(|e| format!(\"query `{fn_name}`: {{e}}\"))? {{");
            if *bang {
                let _ = writeln!(out, "        Some(row) => {dec_fn}(&row).map_err(|e| format!(\"query `{fn_name}` decode: {{e}}\")),");
                let _ = writeln!(out, "        None => Err({}.to_string()),", rust_str_lit(&format!("model `{model}` not found")));
            } else {
                let _ = writeln!(out, "        Some(row) => {dec_fn}(&row).map(Some).map_err(|e| format!(\"query `{fn_name}` decode: {{e}}\")),");
                let _ = writeln!(out, "        None => Ok(None),");
            }
            let _ = writeln!(out, "    }}");
            let _ = writeln!(out, "}}");
            let _ = writeln!(out);
            emit_pg_read_pool_wrapper(fn_name, params_sig, params_arg, &ret_ty, has_read_replica, enable_otel, out);
        }
        ModelQueryKind::Pick { .. } => {
            let rf = p.scalar_field.as_ref().expect("pick scalar field");
            let ret_ty = format!("Option<{}>", rf.ty.as_rust());
            let dec = pg_scalar_decode(rf.ty, rf.optional, "&row", "0usize");
            emit_pg_on_tx_header(fn_name, params_sig, &ret_ty, out);
            emit_pg_plan_bind(prim_c, args, &p.primary_sql.pg_order, &[], out);
            let _ = writeln!(out, "    match q.fetch_optional(exec).await.map_err(|e| format!(\"query `{fn_name}`: {{e}}\"))? {{");
            if let Some(spec) = plan_encrypts_for(p, &rf.name) {
                let sdec = scalar_decrypt_expr(&p.model_table, spec, &rf.name, rf.optional, "raw");
                let _ = writeln!(out, "        Some(row) => {{ let raw = {dec}.map_err(|e| format!(\"query `{fn_name}` decode: {{e}}\"))?; {} }}", if rf.optional { format!("Ok({sdec}?)") } else { format!("Ok(Some({sdec}?))") });
            } else if rf.optional {
                let _ = writeln!(out, "        Some(row) => {dec}.map_err(|e| format!(\"query `{fn_name}` decode: {{e}}\")),");
            } else {
                let _ = writeln!(out, "        Some(row) => {dec}.map(Some).map_err(|e| format!(\"query `{fn_name}` decode: {{e}}\")),");
            }
            let _ = writeln!(out, "        None => Ok(None),");
            let _ = writeln!(out, "    }}");
            let _ = writeln!(out, "}}");
            let _ = writeln!(out);
            emit_pg_read_pool_wrapper(fn_name, params_sig, params_arg, &ret_ty, has_read_replica, enable_otel, out);
        }
        ModelQueryKind::Pluck { .. } => {
            let rf = p.scalar_field.as_ref().expect("pluck scalar field");
            let ret_ty = format!("Vec<{}>", rf.rust_type());
            let dec = pg_scalar_decode(rf.ty, rf.optional, "row", "0usize");
            emit_pg_on_tx_header(fn_name, params_sig, &ret_ty, out);
            emit_pg_plan_bind(prim_c, args, &p.primary_sql.pg_order, &[], out);
            let _ = writeln!(out, "    let rows = q.fetch_all(exec).await.map_err(|e| format!(\"query `{fn_name}`: {{e}}\"))?;");
            if let Some(spec) = plan_encrypts_for(p, &rf.name) {
                let sdec = scalar_decrypt_expr(&p.model_table, spec, &rf.name, rf.optional, "raw");
                let _ = writeln!(out, "    let raws = rows.iter().map(|row| {dec}).collect::<Result<Vec<_>, _>>().map_err(|e| format!(\"query `{fn_name}` decode: {{e}}\"))?;");
                let _ = writeln!(out, "    raws.into_iter().map(|raw| {sdec}).collect::<Result<Vec<_>, _>>()");
            } else {
                let _ = writeln!(out, "    rows.iter().map(|row| {dec}).collect::<Result<Vec<_>, _>>().map_err(|e| format!(\"query `{fn_name}` decode: {{e}}\"))");
            }
            let _ = writeln!(out, "}}");
            let _ = writeln!(out);
            emit_pg_read_pool_wrapper(fn_name, params_sig, params_arg, &ret_ty, has_read_replica, enable_otel, out);
        }
        ModelQueryKind::Aggregate { .. } => {
            let agg_ty = p.aggregate_ty.expect("aggregate scalar type");
            let ret_ty = format!("Option<{}>", agg_ty.as_rust());
            let dec = pg_scalar_decode(agg_ty, true, "&row", "0usize");
            emit_pg_on_tx_header(fn_name, params_sig, &ret_ty, out);
            emit_pg_plan_bind(prim_c, args, &p.primary_sql.pg_order, &[], out);
            let _ = writeln!(out, "    let row = q.fetch_one(exec).await.map_err(|e| format!(\"query `{fn_name}`: {{e}}\"))?;");
            let _ = writeln!(out, "    {dec}.map_err(|e| format!(\"query `{fn_name}` decode: {{e}}\"))");
            let _ = writeln!(out, "}}");
            let _ = writeln!(out);
            emit_pg_read_pool_wrapper(fn_name, params_sig, params_arg, &ret_ty, has_read_replica, enable_otel, out);
        }
        ModelQueryKind::Insert { returning_col, on_duplicate_skip, .. } => {
            let ret_ty = match (&p.scalar_field, returning_col.is_some(), *on_duplicate_skip) {
                (Some(rf), true, true) => format!("Option<{}>", rf.ty.as_rust()),
                (Some(rf), true, false) => rf.rust_type(),
                _ => "u64".to_string(),
            };
            emit_pg_on_tx_header(fn_name, params_sig, &ret_ty, out);
            emit_pg_plan_bind(prim_c, args, &p.primary_sql.pg_order, &[], out);
            if let (Some(rf), true) = (&p.scalar_field, returning_col.is_some()) {
                let dec = pg_scalar_decode(rf.ty, rf.optional, "&row", "0usize");
                let enc_spec = plan_encrypts_for(p, &rf.name);
                if *on_duplicate_skip {
                    let _ = writeln!(out, "    match q.fetch_optional(exec).await.map_err(|e| format!(\"insert `{fn_name}`: {{e}}\"))? {{");
                    if let Some(spec) = enc_spec {
                        let sdec = scalar_decrypt_expr(&p.model_table, spec, &rf.name, rf.optional, "raw");
                        let _ = writeln!(out, "        Some(row) => {{ let raw = {dec}.map_err(|e| format!(\"insert `{fn_name}` decode: {{e}}\"))?; {} }}", if rf.optional { format!("Ok({sdec}?)") } else { format!("Ok(Some({sdec}?))") });
                    } else if rf.optional {
                        let _ = writeln!(out, "        Some(row) => {dec}.map_err(|e| format!(\"insert `{fn_name}` decode: {{e}}\")),");
                    } else {
                        let _ = writeln!(out, "        Some(row) => {dec}.map(Some).map_err(|e| format!(\"insert `{fn_name}` decode: {{e}}\")),");
                    }
                    let _ = writeln!(out, "        None => Ok(None),");
                    let _ = writeln!(out, "    }}");
                } else if let Some(spec) = enc_spec {
                    let sdec = scalar_decrypt_expr(&p.model_table, spec, &rf.name, rf.optional, "raw");
                    let _ = writeln!(out, "    let row = q.fetch_one(exec).await.map_err(|e| format!(\"insert `{fn_name}`: {{e}}\"))?;");
                    let _ = writeln!(out, "    let raw = {dec}.map_err(|e| format!(\"insert `{fn_name}` decode: {{e}}\"))?;");
                    let _ = writeln!(out, "    {sdec}");
                } else {
                    let _ = writeln!(out, "    let row = q.fetch_one(exec).await.map_err(|e| format!(\"insert `{fn_name}`: {{e}}\"))?;");
                    let _ = writeln!(out, "    {dec}.map_err(|e| format!(\"insert `{fn_name}` decode: {{e}}\"))");
                }
            } else {
                let _ = writeln!(out, "    let done = q.execute(exec).await.map_err(|e| format!(\"insert `{fn_name}`: {{e}}\"))?;");
                let _ = writeln!(out, "    Ok(done.rows_affected())");
            }
            let _ = writeln!(out, "}}");
            let _ = writeln!(out);
            emit_pg_pool_wrapper(fn_name, params_sig, params_arg, &ret_ty, enable_otel, out);
        }
        ModelQueryKind::InsertFrom { .. }
        | ModelQueryKind::UpdateAll { .. }
        | ModelQueryKind::Becomes { .. }
        | ModelQueryKind::DeleteAll { .. } => {
            emit_pg_on_tx_header(fn_name, params_sig, "u64", out);
            emit_pg_plan_bind(prim_c, args, &p.primary_sql.pg_order, &[], out);
            let _ = writeln!(out, "    let done = q.execute(exec).await.map_err(|e| format!(\"execute `{fn_name}`: {{e}}\"))?;");
            let _ = writeln!(out, "    Ok(done.rows_affected())");
            let _ = writeln!(out, "}}");
            let _ = writeln!(out);
            emit_pg_pool_wrapper(fn_name, params_sig, params_arg, "u64", enable_otel, out);
        }
        ModelQueryKind::Destroy => {
            let _ = writeln!(out, "#[allow(dead_code)]");
            let _ = writeln!(out, "pub async fn {fn_name}_on_tx(conn: &mut ::sqlx::postgres::PgConnection{params_sig}) -> Result<u64, String> {{");
            for (step, s) in p.destroy_steps.iter().zip(p.extra_sqls.iter()) {
                let step_c = format!("{}_PG", s.const_name);
                match step {
                    DestroyStep::RestrictCheck { assoc_name, .. }
                    | DestroyStep::CascadeSubqueryRestrict { assoc_name, .. } => {
                        let err_msg = rust_str_lit(&format!("cannot delete `{}` because dependent `{assoc_name}` exist", p.spec.model));
                        emit_pg_plan_bind(&step_c, args, &s.pg_order, &[], out);
                        let _ = writeln!(out, "    if q.fetch_optional(&mut *conn).await.map_err(|e| format!(\"query `{fn_name}` restrict: {{e}}\"))?.is_some() {{");
                        let _ = writeln!(out, "        return Err({err_msg}.to_string());");
                        let _ = writeln!(out, "    }}");
                    }
                    DestroyStep::Nullify { .. }
                    | DestroyStep::CascadeSubqueryNullify { .. }
                    | DestroyStep::DeleteChild { .. }
                    | DestroyStep::CascadeSubqueryDelete { .. } => {
                        emit_pg_plan_bind(&step_c, args, &s.pg_order, &[], out);
                        let _ = writeln!(out, "    let _ = q.execute(&mut *conn).await.map_err(|e| format!(\"execute `{fn_name}` cascade: {{e}}\"))?;");
                    }
                }
            }
            emit_pg_plan_bind(prim_c, args, &p.primary_sql.pg_order, &[], out);
            let _ = writeln!(out, "    let done = q.execute(&mut *conn).await.map_err(|e| format!(\"destroy `{fn_name}`: {{e}}\"))?;");
            let _ = writeln!(out, "    Ok(done.rows_affected())");
            let _ = writeln!(out, "}}");
            let _ = writeln!(out);
            let _ = writeln!(out, "pub async fn {fn_name}(handle: &DbHandle{params_sig}) -> Result<u64, String> {{");
            let _ = writeln!(out, "    guard_write_role(current_db_role())?;");
            emit_otel_async_open(out, "u64", enable_otel);
            let _ = writeln!(out, "    let mut tx = handle.begin_tx().await?;");
            let _ = writeln!(out, "    let n = {fn_name}_on_tx(&mut *tx{params_arg}).await?;");
            let _ = writeln!(out, "    tx.commit().await.map_err(|e| format!(\"destroy `{fn_name}` commit: {{e}}\"))?;");
            let _ = writeln!(out, "    Ok(n)");
            emit_otel_async_close(out, "postgresql", fn_name, enable_otel);
            let _ = writeln!(out, "}}");
            let _ = writeln!(out);
        }
        _ => {}
    }
}

pub(crate) fn emit_pg_on_tx_header(fn_name: &str, params_sig: &str, ret_ty: &str, out: &mut String) {
    let _ = writeln!(out, "#[allow(dead_code)]");
    let _ = writeln!(out, "pub async fn {fn_name}_on_tx<'e, E>(exec: E{params_sig}) -> Result<{ret_ty}, String>");
    let _ = writeln!(out, "where E: ::sqlx::Executor<'e, Database = ::sqlx::Postgres> {{");
}

pub(crate) fn emit_pg_read_pool_wrapper(
    fn_name: &str,
    params_sig: &str,
    params_arg: &str,
    ret_ty: &str,
    has_read_replica: bool,
    enable_otel: bool,
    out: &mut String,
) {
    let pool_expr = if has_read_replica { "handle.pool_for(current_db_role_or(DbRole::Reading))" } else { "handle.pool_for(current_db_role())" };
    let _ = writeln!(out, "pub async fn {fn_name}(handle: &DbHandle{params_sig}) -> Result<{ret_ty}, String> {{");
    emit_otel_async_open(out, ret_ty, enable_otel);
    let _ = writeln!(out, "    {fn_name}_on_tx({pool_expr}{params_arg}).await");
    emit_otel_async_close(out, "postgresql", fn_name, enable_otel);
    let _ = writeln!(out, "}}");
    let _ = writeln!(out);
}

pub(crate) fn emit_pg_pool_wrapper(
    fn_name: &str,
    params_sig: &str,
    params_arg: &str,
    ret_ty: &str,
    enable_otel: bool,
    out: &mut String,
) {
    let _ = writeln!(out, "pub async fn {fn_name}(handle: &DbHandle{params_sig}) -> Result<{ret_ty}, String> {{");
    let _ = writeln!(out, "    guard_write_role(current_db_role())?;");
    emit_otel_async_open(out, ret_ty, enable_otel);
    let _ = writeln!(out, "    {fn_name}_on_tx(handle.write_pool(){params_arg}).await");
    emit_otel_async_close(out, "postgresql", fn_name, enable_otel);
    let _ = writeln!(out, "}}");
    let _ = writeln!(out);
}
