use crate::emit::{emit_otel_async_close, emit_otel_async_open, rust_str_lit, to_pascal, to_snake};
use crate::emit_model_encrypts::{
    emit_sqlx_decrypt_ref_locals, emit_sqlx_plan_bind, emit_upsert_pre_encrypts,
    sqlx_decode_field_expr, upsert_bind_expr,
};
use crate::emit_model_pg_ext::{emit_pg_ext_model_fn, emit_pg_on_tx_header, emit_pg_read_pool_wrapper};
use crate::emit_model_sql::{ModelParamSpec, ModelQueryPlan, SynthesizedSql};
use crate::emit_stream::fields_have_string;
use crate::ir::{RecordFieldSpec, SqlIr};
use crate::model::{model_table, table_to_record_fields, AssocKind, ModelQueryKind, ModelSpec};
use r2r_core::types::ScalarType;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

/// Emit `SQL_*_PG` constants for all synthesized model queries.
pub(crate) fn emit_pg_model_consts(plans: &[ModelQueryPlan], out: &mut String) {
    for p in plans {
        let _ = writeln!(out, "pub const {}_PG: &str = {};", p.primary_sql.const_name, rust_str_lit(&p.primary_sql.pg_sql));
        if let Some(ref sec) = p.secondary_sql {
            let _ = writeln!(out, "pub const {}_PG: &str = {};", sec.const_name, rust_str_lit(&sec.pg_sql));
        }
        for ex in &p.extra_sqls {
            let _ = writeln!(out, "pub const {}_PG: &str = {};", ex.const_name, rust_str_lit(&ex.pg_sql));
        }
    }
    if !plans.is_empty() {
        let _ = writeln!(out);
    }
}

/// Emit `prepare_all_queries` checks for all synthesized model queries against PostgreSQL.
pub(crate) fn emit_pg_model_prepares(plans: &[ModelQueryPlan], out: &mut String) {
    for p in plans {
        emit_pg_prepare_one(&p.primary_sql, out);
        if let Some(ref sec) = p.secondary_sql {
            emit_pg_prepare_one(sec, out);
        }
        for ex in &p.extra_sqls {
            emit_pg_prepare_one(ex, out);
        }
    }
}

fn emit_pg_prepare_one(s: &SynthesizedSql, out: &mut String) {
    let c = format!("{}_PG", s.const_name);
    if s.expected_columns.is_empty() {
        let _ = writeln!(out, "    let _ = ::sqlx::Executor::prepare(&mut *conn, ::sqlx::SqlStr::from_static({c})).await.map_err(|e| format!(\"prepare model query `{}`: {{e}}\"))?;", s.query_name);
    } else {
        let _ = writeln!(out, "    {{");
        let _ = writeln!(out, "        let stmt = ::sqlx::Executor::prepare(&mut *conn, ::sqlx::SqlStr::from_static({c})).await.map_err(|e| format!(\"prepare model query `{}`: {{e}}\"))?;", s.query_name);
        let _ = writeln!(out, "        let cols = ::sqlx::Statement::columns(&stmt);");
        for col in &s.expected_columns {
            let _ = writeln!(out, "        if !cols.iter().any(|c| ::sqlx::Column::name(c) == {}) {{", rust_str_lit(col));
            let _ = writeln!(out, "            return Err(\"model query `{}` missing column `{col}`\".to_string());", s.query_name);
            let _ = writeln!(out, "        }}");
        }
        let _ = writeln!(out, "    }}");
    }
}

fn pg_owned_field_expr(f: &RecordFieldSpec, col_expr: &str) -> String {
    match (f.ty, f.optional) {
        (ScalarType::String, false) => format!("pg_get_string(row, {col_expr})?"),
        (ScalarType::String, true) => format!("pg_get_opt_string(row, {col_expr})?"),
        (ScalarType::Bool, false) => format!("pg_get_bool(row, {col_expr})?"),
        (ScalarType::Bool, true) => format!("pg_get_opt_bool(row, {col_expr})?"),
        (ScalarType::F64, false) => format!("pg_get_f64(row, {col_expr})?"),
        (ScalarType::F64, true) => format!("pg_get_opt_f64(row, {col_expr})?"),
        (ScalarType::I64 | ScalarType::I32, false) => format!("::sqlx::Row::try_get::<{}, _>(row, {col_expr})?", f.ty.as_rust()),
        (ScalarType::I64 | ScalarType::I32, true) => format!("::sqlx::Row::try_get::<Option<{}>, _>(row, {col_expr})?", f.ty.as_rust()),
    }
}

/// Emit PostgreSQL row decoders for every `ModelSpec` and its `belongs_to` joined composites.
pub(crate) fn emit_pg_model_decoders(ir: &SqlIr, out: &mut String) {
    let model_map: BTreeMap<&str, &ModelSpec> = ir.models.iter().map(|m| (m.name.as_str(), m)).collect();
    let mut fields_map: BTreeMap<&str, Vec<RecordFieldSpec>> = BTreeMap::new();
    for m in &ir.models {
        let fields = model_table(m, ir.schema.as_ref()).map(table_to_record_fields).unwrap_or_default();
        let row_param = if fields.is_empty() { "_row" } else { "row" };
        let _ = writeln!(out, "#[allow(dead_code)]");
        let _ = writeln!(out, "fn decode_model_{}({row_param}: &::sqlx::postgres::PgRow) -> Result<{}, ::sqlx::Error> {{", to_snake(&m.name), m.name);
        let _ = writeln!(out, "    Ok({} {{", m.name);
        for f in &fields {
            let expr = sqlx_decode_field_expr(&m.table, &m.encrypts, f, pg_owned_field_expr(f, &rust_str_lit(&f.name)));
            let _ = writeln!(out, "        {}: {expr},", crate::model_ext::rust_field_ident(&f.name));
        }
        let _ = writeln!(out, "    }})");
        let _ = writeln!(out, "}}");
        let _ = writeln!(out);
        fields_map.insert(m.name.as_str(), fields);
    }
    for m in &ir.models {
        let Some(fields) = fields_map.get(m.name.as_str()) else { continue; };
        for a in &m.associations {
            if a.kind != AssocKind::BelongsTo { continue; }
            let Some(tm) = model_map.get(a.target_model.as_str()) else { continue; };
            let Some(tfields) = fields_map.get(tm.name.as_str()) else { continue; };
            let assoc_pascal = to_pascal(&a.name);
            let _ = writeln!(out, "#[allow(dead_code)]");
            let _ = writeln!(out, "fn decode_model_{}_with_{}(row: &::sqlx::postgres::PgRow) -> Result<{}With{assoc_pascal}, ::sqlx::Error> {{", to_snake(&m.name), a.name, m.name);
            let _ = writeln!(out, "    Ok({}With{assoc_pascal} {{", m.name);
            for f in fields {
                let expr = sqlx_decode_field_expr(&m.table, &m.encrypts, f, pg_owned_field_expr(f, &rust_str_lit(&f.name)));
                let _ = writeln!(out, "        {}: {expr},", crate::model_ext::rust_field_ident(&f.name));
            }
            let _ = writeln!(out, "        {}: {} {{", a.name, tm.name);
            for tf in tfields {
                let alias = format!("{}__{}", a.name, tf.name);
                let expr = sqlx_decode_field_expr(&tm.table, &tm.encrypts, tf, pg_owned_field_expr(tf, &rust_str_lit(&alias)));
                let _ = writeln!(out, "            {}: {expr},", crate::model_ext::rust_field_ident(&tf.name));
            }
            let _ = writeln!(out, "        }},");
            let _ = writeln!(out, "    }})");
            let _ = writeln!(out, "}}");
            let _ = writeln!(out);
        }
    }
}

/// Hoist PostgreSQL column ordinals once from `cols` for zero-copy streaming.
pub(crate) fn emit_pg_hoist_ordinals(
    fields: &[RecordFieldSpec],
    col_prefix: &str,
    var_prefix: &str,
    indent: &str,
    out: &mut String,
) {
    for f in fields {
        let cname = format!("{col_prefix}{}", f.name);
        let _ = writeln!(
            out,
            "{indent}let idx_{var_prefix}{} = pg_col_ordinal(cols, {})?;",
            f.name,
            rust_str_lit(&cname)
        );
    }
}

/// Emit zero-copy borrowed field decodes from a PostgreSQL `row` using hoisted ordinals.
pub(crate) fn emit_pg_decode_ref_fields(
    fields: &[RecordFieldSpec],
    var_prefix: &str,
    qname: &str,
    indent: &str,
    out: &mut String,
) {
    for f in fields {
        let vname = format!("{var_prefix}{}", f.name);
        let idx = format!("idx_{vname}");
        let expr = match (f.ty, f.optional) {
            (ScalarType::String, false) => format!("pg_get_borrowed_str(row, {idx})"),
            (ScalarType::String, true) => format!("pg_get_opt_borrowed_str(row, {idx})"),
            (ScalarType::Bool, false) => format!("pg_get_bool(row, {idx})"),
            (ScalarType::Bool, true) => format!("pg_get_opt_bool(row, {idx})"),
            (ScalarType::F64, false) => format!("pg_get_f64(row, {idx})"),
            (ScalarType::F64, true) => format!("pg_get_opt_f64(row, {idx})"),
            (ScalarType::I64 | ScalarType::I32, false) => format!("::sqlx::Row::try_get::<{}, usize>(row, {idx})", f.ty.as_rust()),
            (ScalarType::I64 | ScalarType::I32, true) => format!("::sqlx::Row::try_get::<Option<{}>, usize>(row, {idx})", f.ty.as_rust()),
        };
        let _ = writeln!(out, "{indent}let {vname} = {expr}.map_err(|e| format!(\"query `{qname}` col `{}`: {{e}}\"))?;", f.name);
    }
}

/// Emit struct literal field assignment expression for PostgreSQL borrowed ref row.
pub(crate) fn pg_ref_field_val(f: &RecordFieldSpec, var_prefix: &str) -> String {
    let vname = format!("{var_prefix}{}", f.name);
    match (f.ty, f.optional) {
        (ScalarType::String, false) => format!("{vname}.as_str()"),
        (ScalarType::String, true) => format!("{vname}.as_ref().map(|s| s.as_str())"),
        _ => vname,
    }
}

pub(crate) fn emit_pg_plan_bind(
    const_name: &str,
    args: &[ModelParamSpec],
    order: &[String],
    extra: &[(&str, &str)],
    out: &mut String,
) {
    emit_sqlx_plan_bind(const_name, args, order, extra, out);
}

/// Emit all typed async PostgreSQL `*_on_tx` and pool functions for synthesized `ModelQueryPlan`s.
pub(crate) fn emit_pg_model_fns(
    ir: &SqlIr,
    plans: &[ModelQueryPlan],
    enable_otel: bool,
    out: &mut String,
) {
    let replica_models: BTreeSet<&str> = ir.models.iter().filter(|m| crate::model_has_read_replica(m)).map(|m| m.name.as_str()).collect();
    for p in plans {
        let has_replica = replica_models.contains(p.spec.model.as_str());
        let read_pool_expr = if has_replica { "handle.pool_for(current_db_role_or(DbRole::Reading))" } else { "handle.pool_for(current_db_role())" };
        let fn_name = &p.spec.fn_name;
        let prim_c = format!("{}_PG", p.primary_sql.const_name);
        let args: &[ModelParamSpec] = p.params_struct.as_ref().map(|(_, a)| a.as_slice()).unwrap_or(&[]);
        let params_sig = p.params_struct.as_ref().map(|(n, _)| format!(", params: &{n}")).unwrap_or_default();
        let params_arg = if p.params_struct.is_some() { ", params" } else { "" };
        let (row_ty, ref_ty, dec_fn) = match &p.eager_assoc {
            Some((aname, _, _, _)) => (
                format!("{}With{}", p.spec.model, to_pascal(aname)),
                format!("{}With{}Ref", p.spec.model, to_pascal(aname)),
                format!("decode_model_{}_with_{aname}", to_snake(&p.spec.model)),
            ),
            None => (
                p.spec.model.clone(),
                format!("{}Ref", p.spec.model),
                format!("decode_model_{}", to_snake(&p.spec.model)),
            ),
        };

        match &p.spec.kind {
            ModelQueryKind::Count { .. } => {
                emit_pg_on_tx_header(fn_name, &params_sig, "i64", out);
                emit_pg_plan_bind(&prim_c, args, &p.primary_sql.pg_order, &[], out);
                let _ = writeln!(out, "    let row = q.fetch_one(exec).await.map_err(|e| format!(\"query `{fn_name}`: {{e}}\"))?;");
                let _ = writeln!(out, "    ::sqlx::Row::try_get::<i64, _>(&row, 0usize).map_err(|e| format!(\"query `{fn_name}` decode: {{e}}\"))");
                let _ = writeln!(out, "}}");
                let _ = writeln!(out);
                emit_pg_read_pool_wrapper(fn_name, &params_sig, params_arg, "i64", has_replica, enable_otel, out);
            }
            ModelQueryKind::Find { .. } => {
                let ret_ty = format!("Option<{row_ty}>");
                emit_pg_on_tx_header(fn_name, &params_sig, &ret_ty, out);
                emit_pg_plan_bind(&prim_c, args, &p.primary_sql.pg_order, &[], out);
                let _ = writeln!(out, "    match q.fetch_optional(exec).await.map_err(|e| format!(\"query `{fn_name}`: {{e}}\"))? {{");
                let _ = writeln!(out, "        Some(row) => {dec_fn}(&row).map(Some).map_err(|e| format!(\"query `{fn_name}` decode: {{e}}\")),");
                let _ = writeln!(out, "        None => Ok(None),");
                let _ = writeln!(out, "    }}");
                let _ = writeln!(out, "}}");
                let _ = writeln!(out);
                emit_pg_read_pool_wrapper(fn_name, &params_sig, params_arg, &ret_ty, has_replica, enable_otel, out);

                let _ = writeln!(out, "pub async fn with_{fn_name}_ref<R, F>(handle: &DbHandle{params_sig}, f: F) -> Result<Option<R>, String>");
                let _ = writeln!(out, "where F: FnOnce(&{ref_ty}<'_>) -> Result<R, String> {{");
                emit_otel_async_open(out, "Option<R>", enable_otel);
                emit_pg_plan_bind(&prim_c, args, &p.primary_sql.pg_order, &[], out);
                let _ = writeln!(out, "    match q.fetch_optional({read_pool_expr}).await.map_err(|e| format!(\"query `{fn_name}`: {{e}}\"))? {{");
                let _ = writeln!(out, "        None => Ok(None),");
                let _ = writeln!(out, "        Some(ref row) => {{");
                let _ = writeln!(out, "            let cols = ::sqlx::Row::columns(row);");
                emit_pg_plan_hoist(p, "            ", out);
                emit_pg_plan_ref_build(p, fn_name, "            ", out);
                let _ = writeln!(out, "            f(&ref_row).map(Some)");
                let _ = writeln!(out, "        }}");
                let _ = writeln!(out, "    }}");
                emit_otel_async_close(out, "postgresql", &format!("with_{fn_name}_ref"), enable_otel);
                let _ = writeln!(out, "}}");
                let _ = writeln!(out);
            }
            ModelQueryKind::List { reverse_rows, .. } => {
                let ret_ty = format!("Vec<{row_ty}>");
                emit_pg_on_tx_header(fn_name, &params_sig, &ret_ty, out);
                emit_pg_plan_bind(&prim_c, args, &p.primary_sql.pg_order, &[], out);
                let _ = writeln!(out, "    let rows = q.fetch_all(exec).await.map_err(|e| format!(\"query `{fn_name}`: {{e}}\"))?;");
                if *reverse_rows {
                    let _ = writeln!(out, "    let mut out = rows.iter().map({dec_fn}).collect::<Result<Vec<_>, _>>().map_err(|e| format!(\"query `{fn_name}` decode: {{e}}\"))?;");
                    let _ = writeln!(out, "    out.reverse();");
                    let _ = writeln!(out, "    Ok(out)");
                } else {
                    let _ = writeln!(out, "    rows.iter().map({dec_fn}).collect::<Result<Vec<_>, _>>().map_err(|e| format!(\"query `{fn_name}` decode: {{e}}\"))");
                }
                let _ = writeln!(out, "}}");
                let _ = writeln!(out);
                emit_pg_read_pool_wrapper(fn_name, &params_sig, params_arg, &ret_ty, has_replica, enable_otel, out);

                let _ = writeln!(out, "pub async fn for_each_{fn_name}_ref<F>(handle: &DbHandle{params_sig}, mut f: F) -> Result<(), String>");
                let _ = writeln!(out, "where F: FnMut(&{ref_ty}<'_>) -> Result<(), String> {{");
                emit_otel_async_open(out, "()", enable_otel);
                emit_pg_plan_bind(&prim_c, args, &p.primary_sql.pg_order, &[], out);
                let _ = writeln!(out, "    let rows = q.fetch_all({read_pool_expr}).await.map_err(|e| format!(\"query `{fn_name}`: {{e}}\"))?;");
                let _ = writeln!(out, "    if !rows.is_empty() {{");
                let _ = writeln!(out, "        let cols = ::sqlx::Row::columns(&rows[0]);");
                emit_pg_plan_hoist(p, "        ", out);
                let _ = writeln!(out, "        for row in &rows {{");
                emit_pg_plan_ref_build(p, fn_name, "            ", out);
                let _ = writeln!(out, "            f(&ref_row)?;");
                let _ = writeln!(out, "        }}");
                let _ = writeln!(out, "    }}");
                let _ = writeln!(out, "    Ok(())");
                emit_otel_async_close(out, "postgresql", &format!("for_each_{fn_name}_ref"), enable_otel);
                let _ = writeln!(out, "}}");
                let _ = writeln!(out);
            }
            ModelQueryKind::Paginate { .. } => {
                let sec = p.secondary_sql.as_ref().expect("paginate count SQL");
                let count_c = format!("{}_PG", sec.const_name);
                let _ = writeln!(out, "#[allow(dead_code)]");
                let _ = writeln!(out, "pub async fn {fn_name}_on_tx(conn: &mut ::sqlx::postgres::PgConnection{params_sig}, page: i64, per_page: i64) -> Result<Page<{row_ty}>, String> {{");
                let _ = writeln!(out, "    let current_page = page.max(1);");
                let _ = writeln!(out, "    let per_page = per_page.clamp(1, 1000);");
                let _ = writeln!(out, "    let offset = (current_page - 1).saturating_mul(per_page);");
                emit_pg_plan_bind(&count_c, args, &sec.pg_order, &[], out);
                let _ = writeln!(out, "    let crow = q.fetch_one(&mut *conn).await.map_err(|e| format!(\"query `{fn_name}` count: {{e}}\"))?;");
                let _ = writeln!(out, "    let total_count: i64 = ::sqlx::Row::try_get(&crow, 0usize).map_err(|e| format!(\"query `{fn_name}` count decode: {{e}}\"))?;");
                let _ = writeln!(out, "    let total_pages = if total_count <= 0 {{ 0 }} else {{ (total_count + per_page - 1) / per_page }};");
                emit_pg_plan_bind(&prim_c, args, &p.primary_sql.pg_order, &[("limit", "per_page"), ("offset", "offset")], out);
                let _ = writeln!(out, "    let rows = q.fetch_all(&mut *conn).await.map_err(|e| format!(\"query `{fn_name}`: {{e}}\"))?;");
                let _ = writeln!(out, "    let items = rows.iter().map({dec_fn}).collect::<Result<Vec<_>, _>>().map_err(|e| format!(\"query `{fn_name}` decode: {{e}}\"))?;");
                let _ = writeln!(out, "    Ok(Page {{ items, meta: PageMeta {{ current_page, per_page, total_count, total_pages }} }})");
                let _ = writeln!(out, "}}");
                let _ = writeln!(out);

                let _ = writeln!(out, "pub async fn {fn_name}(handle: &DbHandle{params_sig}, page: i64, per_page: i64) -> Result<Page<{row_ty}>, String> {{");
                emit_otel_async_open(out, &format!("Page<{row_ty}>"), enable_otel);
                emit_pg_paginate_join(fn_name, read_pool_expr, &count_c, &prim_c, args, &sec.pg_order, &p.primary_sql.pg_order, out);
                let _ = writeln!(out, "    let items = rows.iter().map({dec_fn}).collect::<Result<Vec<_>, _>>().map_err(|e| format!(\"query `{fn_name}` decode: {{e}}\" ))?;");
                let _ = writeln!(out, "    Ok(Page {{ items, meta: PageMeta {{ current_page, per_page, total_count, total_pages }} }})");
                emit_otel_async_close(out, "postgresql", fn_name, enable_otel);
                let _ = writeln!(out, "}}");
                let _ = writeln!(out);

                let _ = writeln!(out, "pub async fn for_each_{fn_name}_ref<F>(handle: &DbHandle{params_sig}, page: i64, per_page: i64, mut f: F) -> Result<PageMeta, String>");
                let _ = writeln!(out, "where F: FnMut(&{ref_ty}<'_>) -> Result<(), String> {{");
                emit_otel_async_open(out, "PageMeta", enable_otel);
                emit_pg_paginate_join(fn_name, read_pool_expr, &count_c, &prim_c, args, &sec.pg_order, &p.primary_sql.pg_order, out);
                let _ = writeln!(out, "    if !rows.is_empty() {{");
                let _ = writeln!(out, "        let cols = ::sqlx::Row::columns(&rows[0]);");
                emit_pg_plan_hoist(p, "        ", out);
                let _ = writeln!(out, "        for row in &rows {{");
                emit_pg_plan_ref_build(p, fn_name, "            ", out);
                let _ = writeln!(out, "            f(&ref_row)?;");
                let _ = writeln!(out, "        }}");
                let _ = writeln!(out, "    }}");
                let _ = writeln!(out, "    Ok(PageMeta {{ current_page, per_page, total_count, total_pages }})");
                emit_otel_async_close(out, "postgresql", &format!("for_each_{fn_name}_ref"), enable_otel);
                let _ = writeln!(out, "}}");
                let _ = writeln!(out);
            }
            ModelQueryKind::Includes { .. } => {
                crate::emit_model_includes::emit_pg_includes_fn(p, &prim_c, &params_sig, params_arg, args, has_replica, enable_otel, out);
            }
            ModelQueryKind::Preload { .. } => {
                crate::emit_model_includes::emit_pg_preload_fn(p, &prim_c, &params_sig, params_arg, args, has_replica, enable_otel, out);
            }
            ModelQueryKind::FindBatch { .. } => {
                crate::emit_model_r2::emit_pg_find_batch_fn(p, &prim_c, &params_sig, params_arg, args, has_replica, enable_otel, out);
            }
            ModelQueryKind::GroupHaving { .. } => {
                let (row_name, row_fields) = p.group_row_struct.as_ref().expect("group row struct");
                let ret_ty = format!("Vec<{row_name}>");
                emit_pg_on_tx_header(fn_name, &params_sig, &ret_ty, out);
                emit_pg_plan_bind(&prim_c, args, &p.primary_sql.pg_order, &[], out);
                let _ = writeln!(out, "    let rows = q.fetch_all(exec).await.map_err(|e| format!(\"query `{fn_name}`: {{e}}\"))?;");
                let _ = writeln!(out, "    rows.iter().map(|row| Ok::<_, ::sqlx::Error>({row_name} {{");
                for f in row_fields {
                    let expr = sqlx_decode_field_expr(&p.model_table, &p.model_encrypts, f, pg_owned_field_expr(f, &rust_str_lit(&f.name)));
                    let _ = writeln!(out, "        {}: {expr},", crate::model_ext::rust_field_ident(&f.name));
                }
                let _ = writeln!(out, "    }})).collect::<Result<Vec<_>, _>>().map_err(|e| format!(\"query `{fn_name}` decode: {{e}}\"))");
                let _ = writeln!(out, "}}");
                let _ = writeln!(out);
                emit_pg_read_pool_wrapper(fn_name, &params_sig, params_arg, &ret_ty, has_replica, enable_otel, out);
            }
            ModelQueryKind::UpsertAll { columns, .. } => {
                let f_map: BTreeMap<&str, &RecordFieldSpec> = p.fields.iter().map(|f| (f.name.as_str(), f)).collect();
                let _ = writeln!(out, "#[allow(dead_code)]");
                let _ = writeln!(out, "pub async fn {fn_name}_on_tx(conn: &mut ::sqlx::postgres::PgConnection, items: &[{}]) -> Result<u64, String> {{", p.spec.model);
                let _ = writeln!(out, "    if items.is_empty() {{ return Ok(0); }}");
                let _ = writeln!(out, "    let mut total = 0u64;");
                let _ = writeln!(out, "    for item in items {{");
                emit_upsert_pre_encrypts(p, columns, "        ", out);
                let _ = write!(out, "        let q = ::sqlx::query({prim_c})");
                for c in columns {
                    let _ = write!(out, ".bind({})", upsert_bind_expr(p, c, &f_map));
                }
                let _ = writeln!(out, ";");
                let _ = writeln!(out, "        let done = q.execute(&mut *conn).await.map_err(|e| format!(\"upsert `{fn_name}`: {{e}}\"))?;");
                let _ = writeln!(out, "        total += done.rows_affected();");
                let _ = writeln!(out, "    }}");
                let _ = writeln!(out, "    Ok(total)");
                let _ = writeln!(out, "}}");
                let _ = writeln!(out);
                let _ = writeln!(out, "pub async fn {fn_name}(handle: &DbHandle, items: &[{}]) -> Result<u64, String> {{", p.spec.model);
                let _ = writeln!(out, "    guard_write_role(current_db_role())?;");
                emit_otel_async_open(out, "u64", enable_otel);
                let _ = writeln!(out, "    if items.is_empty() {{");
                let _ = writeln!(out, "        Ok(0)");
                let _ = writeln!(out, "    }} else {{");
                let _ = writeln!(out, "        let mut tx = handle.pool.begin().await.map_err(|e| format!(\"upsert `{fn_name}` begin: {{e}}\"))?;");
                let _ = writeln!(out, "        let total = {fn_name}_on_tx(&mut *tx, items).await?;");
                let _ = writeln!(out, "        tx.commit().await.map_err(|e| format!(\"upsert `{fn_name}` commit: {{e}}\"))?;");
                let _ = writeln!(out, "        Ok(total)");
                let _ = writeln!(out, "    }}");
                emit_otel_async_close(out, "postgresql", fn_name, enable_otel);
                let _ = writeln!(out, "}}");
                let _ = writeln!(out);
            }
            _ => {
                emit_pg_ext_model_fn(p, &prim_c, &params_sig, params_arg, args, has_replica, enable_otel, out);
            }
        }
    }
}

fn emit_pg_paginate_join(
    fn_name: &str,
    read_pool_expr: &str,
    count_c: &str,
    prim_c: &str,
    args: &[ModelParamSpec],
    sec_order: &[String],
    prim_order: &[String],
    out: &mut String,
) {
    let _ = writeln!(out, "    let current_page = page.max(1);");
    let _ = writeln!(out, "    let per_page = per_page.clamp(1, 1000);");
    let _ = writeln!(out, "    let offset = (current_page - 1).saturating_mul(per_page);");
    let _ = writeln!(out, "    let pool = {read_pool_expr};");
    let _ = writeln!(out, "    let (crow, rows) = ::tokio::try_join!(");
    let _ = writeln!(out, "        async {{");
    emit_pg_plan_bind(count_c, args, sec_order, &[], out);
    let _ = writeln!(out, "            q.fetch_one(pool).await.map_err(|e| format!(\"query `{fn_name}` count: {{e}}\" ))");
    let _ = writeln!(out, "        }},");
    let _ = writeln!(out, "        async {{");
    emit_pg_plan_bind(prim_c, args, prim_order, &[("limit", "per_page"), ("offset", "offset")], out);
    let _ = writeln!(out, "            q.fetch_all(pool).await.map_err(|e| format!(\"query `{fn_name}`: {{e}}\" ))");
    let _ = writeln!(out, "        }}");
    let _ = writeln!(out, "    )?;");
    let _ = writeln!(out, "    let total_count: i64 = ::sqlx::Row::try_get(&crow, 0usize).map_err(|e| format!(\"query `{fn_name}` count decode: {{e}}\" ))?;");
    let _ = writeln!(out, "    let total_pages = if total_count <= 0 {{ 0 }} else {{ (total_count + per_page - 1) / per_page }};");
}

fn emit_pg_plan_hoist(p: &ModelQueryPlan, indent: &str, out: &mut String) {
    emit_pg_hoist_ordinals(&p.fields, "", "v_", indent, out);
    if let Some((ref aname, _, _, ref tfields)) = p.eager_assoc {
        emit_pg_hoist_ordinals(tfields, &format!("{aname}__"), "a_", indent, out);
    }
}

fn emit_pg_plan_ref_build(p: &ModelQueryPlan, fn_name: &str, indent: &str, out: &mut String) {
    emit_pg_decode_ref_fields(&p.fields, "v_", fn_name, indent, out);
    emit_sqlx_decrypt_ref_locals(&p.model_table, &p.model_encrypts, &p.fields, "v_", fn_name, indent, out);
    if let Some((ref aname, ref tmodel, ref ttable, ref tfields)) = p.eager_assoc {
        emit_pg_decode_ref_fields(tfields, "a_", fn_name, indent, out);
        emit_sqlx_decrypt_ref_locals(ttable, &p.eager_encrypts, tfields, "a_", fn_name, indent, out);
        let assoc_pascal = to_pascal(aname);
        let _ = writeln!(out, "{indent}let ref_row = {}With{assoc_pascal}Ref {{", p.spec.model);
        for f in &p.fields {
            let _ = writeln!(out, "{indent}    {}: {},", f.name, pg_ref_field_val(f, "v_"));
        }
        let _ = writeln!(out, "{indent}    {aname}: {tmodel}Ref {{");
        for tf in tfields {
            let _ = writeln!(out, "{indent}        {}: {},", tf.name, pg_ref_field_val(tf, "a_"));
        }
        if !fields_have_string(tfields) {
            let _ = writeln!(out, "{indent}        _marker: std::marker::PhantomData,");
        }
        let _ = writeln!(out, "{indent}    }},");
        let _ = writeln!(out, "{indent}}};");
    } else {
        let _ = writeln!(out, "{indent}let ref_row = {}Ref {{", p.spec.model);
        for f in &p.fields {
            let _ = writeln!(out, "{indent}    {}: {},", f.name, pg_ref_field_val(f, "v_"));
        }
        if !fields_have_string(&p.fields) {
            let _ = writeln!(out, "{indent}    _marker: std::marker::PhantomData,");
        }
        let _ = writeln!(out, "{indent}}};");
    }
}
