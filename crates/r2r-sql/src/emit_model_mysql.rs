use crate::emit::{emit_otel_async_close, emit_otel_async_open, rust_str_lit, to_pascal, to_snake};
use crate::emit_model_encrypts::{
    emit_sqlx_decrypt_ref_locals, emit_sqlx_plan_bind, emit_upsert_pre_encrypts,
    sqlx_decode_field_expr, upsert_bind_expr,
};
use crate::emit_model_mysql_ext::{emit_mysql_ext_model_fn, emit_mysql_on_tx_header, emit_mysql_read_pool_wrapper};
use crate::emit_model_sql::{ModelParamSpec, ModelQueryPlan, SynthesizedSql};
use crate::emit_stream::fields_have_string;
use crate::ir::{RecordFieldSpec, SqlIr};
use crate::model::{model_table, table_to_record_fields, AssocKind, ModelQueryKind, ModelSpec};
use r2r_core::types::ScalarType;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

/// Emit `SQL_*_MYSQL` constants for all synthesized model queries.
pub(crate) fn emit_mysql_model_consts(plans: &[ModelQueryPlan], out: &mut String) {
    for p in plans {
        let _ = writeln!(out, "pub const {}_MYSQL: &str = {};", p.primary_sql.const_name, rust_str_lit(&p.primary_sql.mysql_sql));
        if let Some(ref sh) = p.primary_sql.mysql_shallow_sql {
            let _ = writeln!(out, "pub const {}_SHALLOW_MYSQL: &str = {};", p.primary_sql.const_name, rust_str_lit(sh));
        }
        if let Some(ref sec) = p.secondary_sql {
            let _ = writeln!(out, "pub const {}_MYSQL: &str = {};", sec.const_name, rust_str_lit(&sec.mysql_sql));
        }
        for ex in &p.extra_sqls {
            let _ = writeln!(out, "pub const {}_MYSQL: &str = {};", ex.const_name, rust_str_lit(&ex.mysql_sql));
        }
    }
    if !plans.is_empty() {
        let _ = writeln!(out);
    }
}

/// Emit `prepare_all_queries` checks for all synthesized model queries against MySQL.
pub(crate) fn emit_mysql_model_prepares(plans: &[ModelQueryPlan], out: &mut String) {
    for p in plans {
        emit_mysql_prepare_one(&p.primary_sql, out);
        if let Some(ref sec) = p.secondary_sql {
            emit_mysql_prepare_one(sec, out);
        }
        for ex in &p.extra_sqls {
            emit_mysql_prepare_one(ex, out);
        }
    }
}

fn emit_mysql_prepare_one(s: &SynthesizedSql, out: &mut String) {
    let c = format!("{}_MYSQL", s.const_name);
    emit_mysql_prepare_const(&c, &s.query_name, &s.expected_columns, out);
    if s.mysql_shallow_sql.is_some() {
        let sh_c = format!("{}_SHALLOW_MYSQL", s.const_name);
        emit_mysql_prepare_const(&sh_c, &s.query_name, &s.expected_columns, out);
    }
}

fn emit_mysql_prepare_const(const_ident: &str, query_name: &str, expected_columns: &[String], out: &mut String) {
    if expected_columns.is_empty() {
        let _ = writeln!(out, "    let _ = ::sqlx::Executor::prepare(&mut *conn, ::sqlx::SqlStr::from_static({const_ident})).await.map_err(|e| format!(\"prepare model query `{query_name}`: {{e}}\"))?;");
    } else {
        let _ = writeln!(out, "    {{");
        let _ = writeln!(out, "        let stmt = ::sqlx::Executor::prepare(&mut *conn, ::sqlx::SqlStr::from_static({const_ident})).await.map_err(|e| format!(\"prepare model query `{query_name}`: {{e}}\"))?;");
        let _ = writeln!(out, "        let cols = ::sqlx::Statement::columns(&stmt);");
        for col in expected_columns {
            let _ = writeln!(out, "        if !cols.iter().any(|c| ::sqlx::Column::name(c) == {}) {{", rust_str_lit(col));
            let _ = writeln!(out, "            return Err(\"model query `{query_name}` missing column `{col}`\".to_string());");
            let _ = writeln!(out, "        }}");
        }
        let _ = writeln!(out, "    }}");
    }
}

pub(crate) fn mysql_owned_field_expr(f: &RecordFieldSpec, col_expr: &str) -> String {
    match (f.ty, f.optional) {
        (ScalarType::String, false) => format!("db_get_string(row, {col_expr})?"),
        (ScalarType::String, true) => format!("db_get_opt_string(row, {col_expr})?"),
        (ScalarType::Bool, false) => format!("db_get_bool(row, {col_expr})?"),
        (ScalarType::Bool, true) => format!("db_get_opt_bool(row, {col_expr})?"),
        (ScalarType::F64, false) => format!("db_get_f64(row, {col_expr})?"),
        (ScalarType::F64, true) => format!("db_get_opt_f64(row, {col_expr})?"),
        (ScalarType::I64 | ScalarType::I32, false) => format!("::sqlx::Row::try_get::<{}, _>(row, {col_expr})?", f.ty.as_rust()),
        (ScalarType::I64 | ScalarType::I32, true) => format!("::sqlx::Row::try_get::<Option<{}>, _>(row, {col_expr})?", f.ty.as_rust()),
    }
}

/// Emit MySQL row decoders for every `ModelSpec` and its `belongs_to` joined composites.
pub(crate) fn emit_mysql_model_decoders(ir: &SqlIr, out: &mut String) {
    let model_map: BTreeMap<&str, &ModelSpec> = ir.models.iter().map(|m| (m.name.as_str(), m)).collect();
    let mut fields_map: BTreeMap<&str, Vec<RecordFieldSpec>> = BTreeMap::new();
    for m in &ir.models {
        let fields = model_table(m, ir.schema.as_ref()).map(table_to_record_fields).unwrap_or_default();
        let row_param = if fields.is_empty() { "_row" } else { "row" };
        let _ = writeln!(out, "#[allow(dead_code)]");
        let _ = writeln!(out, "fn decode_model_{}({row_param}: &::sqlx::mysql::MySqlRow) -> Result<{}, ::sqlx::Error> {{", to_snake(&m.name), m.name);
        let _ = writeln!(out, "    Ok({} {{", m.name);
        for (i, f) in fields.iter().enumerate() {
            let expr = sqlx_decode_field_expr(&m.table, &m.encrypts, f, mysql_owned_field_expr(f, &format!("{i}usize")));
            let _ = writeln!(out, "        {}: {expr},", crate::model_ext::rust_field_ident(&f.name));
        }
        let _ = writeln!(out, "    }})");
        let _ = writeln!(out, "}}");
        let snake = to_snake(&m.name);
        let (op, ip) = if fields.is_empty() { ("_offset", "_idx") } else { ("offset", "idx") };
        let _ = writeln!(out, "#[allow(dead_code)]");
        let _ = writeln!(out, "struct ModelIdx{} {{", m.name);
        for f in &fields { let _ = writeln!(out, "    {}: usize,", crate::model_ext::rust_field_ident(&f.name)); }
        let _ = writeln!(out, "}}");
        let _ = writeln!(out, "impl ModelIdx{} {{", m.name);
        let _ = writeln!(out, "    #[allow(dead_code)]");
        let _ = writeln!(out, "    fn from_cols(_cols: &[::sqlx::mysql::MySqlColumn]) -> Result<Self, String> {{ Ok(Self::from_offset(0usize)) }}");
        let _ = writeln!(out, "    #[inline(always)]");
        let _ = writeln!(out, "    #[allow(dead_code)]");
        let _ = writeln!(out, "    fn from_offset({op}: usize) -> Self {{");
        let _ = writeln!(out, "        Self {{");
        for (i, f) in fields.iter().enumerate() { let _ = writeln!(out, "            {}: offset + {i}usize,", crate::model_ext::rust_field_ident(&f.name)); }
        let _ = writeln!(out, "        }}");
        let _ = writeln!(out, "    }}");
        let _ = writeln!(out, "}}");
        let _ = writeln!(out, "#[allow(dead_code)]");
        let _ = writeln!(out, "fn decode_model_{snake}_idx({row_param}: &::sqlx::mysql::MySqlRow, {ip}: &ModelIdx{}) -> Result<{}, ::sqlx::Error> {{", m.name, m.name);
        let _ = writeln!(out, "    Ok({} {{", m.name);
        for f in &fields {
            let id = crate::model_ext::rust_field_ident(&f.name);
            let expr = sqlx_decode_field_expr(&m.table, &m.encrypts, f, mysql_owned_field_expr(f, &format!("idx.{id}")));
            let _ = writeln!(out, "        {id}: {expr},");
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
            let _ = writeln!(out, "fn decode_model_{}_with_{}(row: &::sqlx::mysql::MySqlRow) -> Result<{}With{assoc_pascal}, ::sqlx::Error> {{", to_snake(&m.name), a.name, m.name);
            let _ = writeln!(out, "    Ok({}With{assoc_pascal} {{", m.name);
            for (i, f) in fields.iter().enumerate() {
                let expr = sqlx_decode_field_expr(&m.table, &m.encrypts, f, mysql_owned_field_expr(f, &format!("{i}usize")));
                let _ = writeln!(out, "        {}: {expr},", crate::model_ext::rust_field_ident(&f.name));
            }
            let _ = writeln!(out, "        {}: {} {{", a.name, tm.name);
            let base = fields.len();
            for (i, tf) in tfields.iter().enumerate() {
                let expr = sqlx_decode_field_expr(&tm.table, &tm.encrypts, tf, mysql_owned_field_expr(tf, &format!("{}usize", base + i)));
                let _ = writeln!(out, "            {}: {expr},", crate::model_ext::rust_field_ident(&tf.name));
            }
            let _ = writeln!(out, "        }},");
            let _ = writeln!(out, "    }})");
            let _ = writeln!(out, "}}");
            let m_sn = to_snake(&m.name);
            let t_sn = to_snake(&tm.name);
            let _ = writeln!(out, "#[allow(dead_code)]");
            let _ = writeln!(out, "struct ModelIdx{}With{assoc_pascal} {{ __base: ModelIdx{}, {}: ModelIdx{} }}", m.name, m.name, a.name, tm.name);
            let _ = writeln!(out, "impl ModelIdx{}With{assoc_pascal} {{", m.name);
            let _ = writeln!(out, "    #[allow(dead_code)]");
            let _ = writeln!(out, "    fn from_cols(_cols: &[::sqlx::mysql::MySqlColumn]) -> Result<Self, String> {{");
            let _ = writeln!(out, "        Ok(Self {{ __base: ModelIdx{}::from_cols(_cols)?, {}: ModelIdx{}::from_offset({}usize) }})", m.name, a.name, tm.name, fields.len());
            let _ = writeln!(out, "    }}");
            let _ = writeln!(out, "}}");
            let _ = writeln!(out, "#[allow(dead_code)]");
            let _ = writeln!(out, "fn decode_model_{m_sn}_with_{}_idx(row: &::sqlx::mysql::MySqlRow, idx: &ModelIdx{}With{assoc_pascal}) -> Result<{}With{assoc_pascal}, ::sqlx::Error> {{", a.name, m.name, m.name);
            let _ = writeln!(out, "    Ok({}With{assoc_pascal} {{", m.name);
            for f in fields {
                let id = crate::model_ext::rust_field_ident(&f.name);
                let expr = sqlx_decode_field_expr(&m.table, &m.encrypts, f, mysql_owned_field_expr(f, &format!("idx.__base.{id}")));
                let _ = writeln!(out, "        {id}: {expr},");
            }
            let _ = writeln!(out, "        {}: decode_model_{t_sn}_idx(row, &idx.{})?,", a.name, a.name);
            let _ = writeln!(out, "    }})");
            let _ = writeln!(out, "}}");
            let _ = writeln!(out);
        }
    }
}

pub(crate) fn emit_mysql_decode_rows(rows_var: &str, idx_ty: &str, dec_idx_fn: &str, fn_name: &str, out_var: &str, out: &mut String) {
    let _ = writeln!(out, "    let mut {out_var} = Vec::with_capacity({rows_var}.len());");
    let _ = writeln!(out, "    if !{rows_var}.is_empty() {{");
    let _ = writeln!(out, "        let __idx = {idx_ty}::from_cols(::sqlx::Row::columns(&{rows_var}[0])).map_err(|e| format!(\"query `{fn_name}` decode: {{e}}\" ))?;");
    let _ = writeln!(out, "        for r in &{rows_var} {{ {out_var}.push({dec_idx_fn}(r, &__idx).map_err(|e| format!(\"query `{fn_name}` decode: {{e}}\" ))?); }}");
    let _ = writeln!(out, "    }}");
}

/// Hoist MySQL column ordinals once from `cols` for zero-copy streaming.
pub(crate) fn emit_mysql_hoist_ordinals(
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
            "{indent}let idx_{var_prefix}{} = db_col_ordinal(cols, {})?;",
            f.name,
            rust_str_lit(&cname)
        );
    }
}

/// Emit zero-copy borrowed field decodes from a MySQL `row` using hoisted ordinals.
pub(crate) fn emit_mysql_decode_ref_fields(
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
            (ScalarType::String, false) => format!("db_get_borrowed_str(row, {idx})"),
            (ScalarType::String, true) => format!("db_get_opt_borrowed_str(row, {idx})"),
            (ScalarType::Bool, false) => format!("db_get_bool(row, {idx})"),
            (ScalarType::Bool, true) => format!("db_get_opt_bool(row, {idx})"),
            (ScalarType::F64, false) => format!("db_get_f64(row, {idx})"),
            (ScalarType::F64, true) => format!("db_get_opt_f64(row, {idx})"),
            (ScalarType::I64 | ScalarType::I32, false) => format!("::sqlx::Row::try_get::<{}, usize>(row, {idx})", f.ty.as_rust()),
            (ScalarType::I64 | ScalarType::I32, true) => format!("::sqlx::Row::try_get::<Option<{}>, usize>(row, {idx})", f.ty.as_rust()),
        };
        let _ = writeln!(out, "{indent}let {vname} = {expr}.map_err(|e| format!(\"query `{qname}` col `{}`: {{e}}\"))?;", f.name);
    }
}

/// Emit struct literal field assignment expression for MySQL borrowed ref row.
pub(crate) fn mysql_ref_field_val(f: &RecordFieldSpec, var_prefix: &str) -> String {
    let vname = format!("{var_prefix}{}", f.name);
    match (f.ty, f.optional) {
        (ScalarType::String, false) => format!("{vname}.as_str()"),
        (ScalarType::String, true) => format!("{vname}.as_ref().map(|s| s.as_str())"),
        _ => vname,
    }
}

pub(crate) fn emit_mysql_plan_bind(
    const_name: &str,
    args: &[ModelParamSpec],
    order: &[String],
    extra: &[(&str, &str)],
    out: &mut String,
) {
    emit_sqlx_plan_bind(const_name, args, order, extra, out);
}

/// Emit all typed async MySQL `*_on_tx` and pool functions for synthesized `ModelQueryPlan`s.
pub(crate) fn emit_mysql_model_fns(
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
        let prim_c = format!("{}_MYSQL", p.primary_sql.const_name);
        let args: &[ModelParamSpec] = p.params_struct.as_ref().map(|(_, a)| a.as_slice()).unwrap_or(&[]);
        let params_sig = p.params_struct.as_ref().map(|(n, _)| format!(", params: &{n}")).unwrap_or_default();
        let params_arg = if p.params_struct.is_some() { ", params" } else { "" };
        let (row_ty, ref_ty, dec_fn, idx_ty) = match &p.eager_assoc {
            Some((aname, _, _, _)) => (
                format!("{}With{}", p.spec.model, to_pascal(aname)),
                format!("{}With{}Ref", p.spec.model, to_pascal(aname)),
                format!("decode_model_{}_with_{aname}", to_snake(&p.spec.model)),
                format!("ModelIdx{}With{}", p.spec.model, to_pascal(aname)),
            ),
            None => (
                p.spec.model.clone(),
                format!("{}Ref", p.spec.model),
                format!("decode_model_{}", to_snake(&p.spec.model)),
                format!("ModelIdx{}", p.spec.model),
            ),
        };
        let dec_idx_fn = format!("{dec_fn}_idx");

        match &p.spec.kind {
            ModelQueryKind::Count { .. } => {
                emit_mysql_on_tx_header(fn_name, &params_sig, "i64", out);
                emit_mysql_plan_bind(&prim_c, args, &p.primary_sql.mysql_order, &[], out);
                let _ = writeln!(out, "    let row = q.fetch_one(exec).await.map_err(|e| format!(\"query `{fn_name}`: {{e}}\"))?;");
                let _ = writeln!(out, "    ::sqlx::Row::try_get::<i64, _>(&row, 0usize).map_err(|e| format!(\"query `{fn_name}` decode: {{e}}\"))");
                let _ = writeln!(out, "}}");
                let _ = writeln!(out);
                emit_mysql_read_pool_wrapper(fn_name, &params_sig, params_arg, "i64", has_replica, enable_otel, out);
            }
            ModelQueryKind::Find { .. } => {
                let ret_ty = format!("Option<{row_ty}>");
                emit_mysql_on_tx_header(fn_name, &params_sig, &ret_ty, out);
                emit_mysql_plan_bind(&prim_c, args, &p.primary_sql.mysql_order, &[], out);
                let _ = writeln!(out, "    match q.fetch_optional(exec).await.map_err(|e| format!(\"query `{fn_name}`: {{e}}\"))? {{");
                let _ = writeln!(out, "        Some(row) => {dec_fn}(&row).map(Some).map_err(|e| format!(\"query `{fn_name}` decode: {{e}}\")),");
                let _ = writeln!(out, "        None => Ok(None),");
                let _ = writeln!(out, "    }}");
                let _ = writeln!(out, "}}");
                let _ = writeln!(out);
                emit_mysql_read_pool_wrapper(fn_name, &params_sig, params_arg, &ret_ty, has_replica, enable_otel, out);

                let _ = writeln!(out, "pub async fn with_{fn_name}_ref<R, F>(handle: &DbHandle{params_sig}, f: F) -> Result<Option<R>, String>");
                let _ = writeln!(out, "where F: FnOnce(&{ref_ty}<'_>) -> Result<R, String> {{");
                emit_otel_async_open(out, "Option<R>", enable_otel);
                emit_mysql_plan_bind(&prim_c, args, &p.primary_sql.mysql_order, &[], out);
                let _ = writeln!(out, "    match q.fetch_optional({read_pool_expr}).await.map_err(|e| format!(\"query `{fn_name}`: {{e}}\"))? {{");
                let _ = writeln!(out, "        None => Ok(None),");
                let _ = writeln!(out, "        Some(ref row) => {{");
                emit_mysql_plan_hoist(p, "            ", out);
                emit_mysql_plan_ref_build(p, fn_name, "            ", out);
                let _ = writeln!(out, "            f(&ref_row).map(Some)");
                let _ = writeln!(out, "        }}");
                let _ = writeln!(out, "    }}");
                emit_otel_async_close(out, "mysql", &format!("with_{fn_name}_ref"), enable_otel);
                let _ = writeln!(out, "}}");
                let _ = writeln!(out);
            }
            ModelQueryKind::List { reverse_rows, .. } => {
                let ret_ty = format!("Vec<{row_ty}>");
                emit_mysql_on_tx_header(fn_name, &params_sig, &ret_ty, out);
                emit_mysql_plan_bind(&prim_c, args, &p.primary_sql.mysql_order, &[], out);
                let _ = writeln!(out, "    let rows = q.fetch_all(exec).await.map_err(|e| format!(\"query `{fn_name}`: {{e}}\"))?;");
                emit_mysql_decode_rows("rows", &idx_ty, &dec_idx_fn, fn_name, "out", out);
                if *reverse_rows { let _ = writeln!(out, "    out.reverse();"); }
                let _ = writeln!(out, "    Ok(out)");
                let _ = writeln!(out, "}}");
                let _ = writeln!(out);
                emit_mysql_read_pool_wrapper(fn_name, &params_sig, params_arg, &ret_ty, has_replica, enable_otel, out);

                let _ = writeln!(out, "pub async fn for_each_{fn_name}_ref<F>(handle: &DbHandle{params_sig}, mut f: F) -> Result<(), String>");
                let _ = writeln!(out, "where F: FnMut(&{ref_ty}<'_>) -> Result<(), String> {{");
                emit_otel_async_open(out, "()", enable_otel);
                emit_mysql_plan_bind(&prim_c, args, &p.primary_sql.mysql_order, &[], out);
                let _ = writeln!(out, "    let rows = q.fetch_all({read_pool_expr}).await.map_err(|e| format!(\"query `{fn_name}`: {{e}}\"))?;");
                let _ = writeln!(out, "    if !rows.is_empty() {{");
                emit_mysql_plan_hoist(p, "        ", out);
                let _ = writeln!(out, "        for row in &rows {{");
                emit_mysql_plan_ref_build(p, fn_name, "            ", out);
                let _ = writeln!(out, "            f(&ref_row)?;");
                let _ = writeln!(out, "        }}");
                let _ = writeln!(out, "    }}");
                let _ = writeln!(out, "    Ok(())");
                emit_otel_async_close(out, "mysql", &format!("for_each_{fn_name}_ref"), enable_otel);
                let _ = writeln!(out, "}}");
                let _ = writeln!(out);
            }
            ModelQueryKind::Paginate { .. } => {
                let sec = p.secondary_sql.as_ref().expect("paginate count SQL");
                let count_c = format!("{}_MYSQL", sec.const_name);
                let page_sql_expr = if p.primary_sql.mysql_shallow_sql.is_some() {
                    format!("if offset > 500 {{ {prim_c} }} else {{ {}_SHALLOW_MYSQL }}", p.primary_sql.const_name)
                } else {
                    prim_c.clone()
                };
                let _ = writeln!(out, "#[allow(dead_code)]");
                let _ = writeln!(out, "pub async fn {fn_name}_on_tx(conn: &mut ::sqlx::mysql::MySqlConnection{params_sig}, page: i64, per_page: i64) -> Result<Page<{row_ty}>, String> {{");
                let _ = writeln!(out, "    let current_page = page.max(1);");
                let _ = writeln!(out, "    let per_page = per_page.clamp(1, 1000);");
                let _ = writeln!(out, "    let offset = (current_page - 1).saturating_mul(per_page);");
                emit_mysql_plan_bind(&count_c, args, &sec.mysql_order, &[], out);
                let _ = writeln!(out, "    let crow = q.fetch_one(&mut *conn).await.map_err(|e| format!(\"query `{fn_name}` count: {{e}}\"))?;");
                let _ = writeln!(out, "    let total_count: i64 = ::sqlx::Row::try_get(&crow, 0usize).map_err(|e| format!(\"query `{fn_name}` count decode: {{e}}\"))?;");
                let _ = writeln!(out, "    let total_pages = if total_count <= 0 {{ 0 }} else {{ (total_count + per_page - 1) / per_page }};");
                let _ = writeln!(out, "    if total_count <= 0 || offset >= total_count {{");
                let _ = writeln!(out, "        return Ok(Page {{ items: Vec::new(), meta: PageMeta {{ current_page, per_page, total_count, total_pages }} }});");
                let _ = writeln!(out, "    }}");
                emit_mysql_plan_bind(&page_sql_expr, args, &p.primary_sql.mysql_order, &[("limit", "per_page"), ("offset", "offset")], out);
                let _ = writeln!(out, "    let rows = q.fetch_all(&mut *conn).await.map_err(|e| format!(\"query `{fn_name}`: {{e}}\"))?;");
                emit_mysql_decode_rows("rows", &idx_ty, &dec_idx_fn, fn_name, "items", out);
                let _ = writeln!(out, "    Ok(Page {{ items, meta: PageMeta {{ current_page, per_page, total_count, total_pages }} }})");
                let _ = writeln!(out, "}}");
                let _ = writeln!(out);

                let _ = writeln!(out, "pub async fn {fn_name}(handle: &DbHandle{params_sig}, page: i64, per_page: i64) -> Result<Page<{row_ty}>, String> {{");
                emit_otel_async_open(out, &format!("Page<{row_ty}>"), enable_otel);
                emit_mysql_paginate_join(fn_name, read_pool_expr, &count_c, &page_sql_expr, args, &sec.mysql_order, &p.primary_sql.mysql_order, out);
                emit_mysql_decode_rows("rows", &idx_ty, &dec_idx_fn, fn_name, "items", out);
                let _ = writeln!(out, "    Ok(Page {{ items, meta: PageMeta {{ current_page, per_page, total_count, total_pages }} }})");
                emit_otel_async_close(out, "mysql", fn_name, enable_otel);
                let _ = writeln!(out, "}}");
                let _ = writeln!(out);

                let _ = writeln!(out, "pub async fn for_each_{fn_name}_ref<F>(handle: &DbHandle{params_sig}, page: i64, per_page: i64, mut f: F) -> Result<PageMeta, String>");
                let _ = writeln!(out, "where F: FnMut(&{ref_ty}<'_>) -> Result<(), String> {{");
                emit_otel_async_open(out, "PageMeta", enable_otel);
                emit_mysql_paginate_join(fn_name, read_pool_expr, &count_c, &page_sql_expr, args, &sec.mysql_order, &p.primary_sql.mysql_order, out);
                let _ = writeln!(out, "    if !rows.is_empty() {{");
                emit_mysql_plan_hoist(p, "        ", out);
                let _ = writeln!(out, "        for row in &rows {{");
                emit_mysql_plan_ref_build(p, fn_name, "            ", out);
                let _ = writeln!(out, "            f(&ref_row)?;");
                let _ = writeln!(out, "        }}");
                let _ = writeln!(out, "    }}");
                let _ = writeln!(out, "    Ok(PageMeta {{ current_page, per_page, total_count, total_pages }})");
                emit_otel_async_close(out, "mysql", &format!("for_each_{fn_name}_ref"), enable_otel);
                let _ = writeln!(out, "}}");
                let _ = writeln!(out);
            }
            ModelQueryKind::Includes { .. } => {
                crate::emit_model_includes::emit_mysql_includes_fn(p, &prim_c, &params_sig, params_arg, args, has_replica, enable_otel, out);
            }
            ModelQueryKind::Preload { .. } => {
                crate::emit_model_includes::emit_mysql_preload_fn(p, &prim_c, &params_sig, params_arg, args, has_replica, enable_otel, out);
            }
            ModelQueryKind::FindBatch { .. } => {
                crate::emit_model_r2::emit_mysql_find_batch_fn(p, &prim_c, &params_sig, params_arg, args, has_replica, enable_otel, out);
            }
            ModelQueryKind::GroupHaving { group_by, .. } => {
                let (row_name, row_fields) = p.group_row_struct.as_ref().expect("group row struct");
                let ret_ty = format!("Vec<{row_name}>");
                let static_ord = row_fields.len() == group_by.len() + 1;
                emit_mysql_on_tx_header(fn_name, &params_sig, &ret_ty, out);
                emit_mysql_plan_bind(&prim_c, args, &p.primary_sql.mysql_order, &[], out);
                let _ = writeln!(out, "    let rows = q.fetch_all(exec).await.map_err(|e| format!(\"query `{fn_name}`: {{e}}\"))?;");
                let _ = writeln!(out, "    rows.iter().map(|row| Ok::<_, ::sqlx::Error>({row_name} {{");
                for (i, f) in row_fields.iter().enumerate() {
                    let col_arg = if static_ord { format!("{i}usize") } else { rust_str_lit(&f.name) };
                    let expr = sqlx_decode_field_expr(&p.model_table, &p.model_encrypts, f, mysql_owned_field_expr(f, &col_arg));
                    let _ = writeln!(out, "        {}: {expr},", crate::model_ext::rust_field_ident(&f.name));
                }
                let _ = writeln!(out, "    }})).collect::<Result<Vec<_>, _>>().map_err(|e| format!(\"query `{fn_name}` decode: {{e}}\"))");
                let _ = writeln!(out, "}}");
                let _ = writeln!(out);
                emit_mysql_read_pool_wrapper(fn_name, &params_sig, params_arg, &ret_ty, has_replica, enable_otel, out);
            }
            ModelQueryKind::UpsertAll { columns, .. } => {
                let f_map: BTreeMap<&str, &RecordFieldSpec> = p.fields.iter().map(|f| (f.name.as_str(), f)).collect();
                let _ = writeln!(out, "#[allow(dead_code)]");
                let _ = writeln!(out, "pub async fn {fn_name}_on_tx(conn: &mut ::sqlx::mysql::MySqlConnection, items: &[{}]) -> Result<u64, String> {{", p.spec.model);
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
                emit_otel_async_close(out, "mysql", fn_name, enable_otel);
                let _ = writeln!(out, "}}");
                let _ = writeln!(out);
            }
            _ => {
                emit_mysql_ext_model_fn(p, &prim_c, &params_sig, params_arg, args, has_replica, enable_otel, out);
            }
        }
    }
}

fn emit_mysql_paginate_join(
    fn_name: &str,
    read_pool_expr: &str,
    count_c: &str,
    page_sql_expr: &str,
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
    emit_mysql_plan_bind(count_c, args, sec_order, &[], out);
    let _ = writeln!(out, "            q.fetch_one(pool).await.map_err(|e| format!(\"query `{fn_name}` count: {{e}}\" ))");
    let _ = writeln!(out, "        }},");
    let _ = writeln!(out, "        async {{");
    emit_mysql_plan_bind(page_sql_expr, args, prim_order, &[("limit", "per_page"), ("offset", "offset")], out);
    let _ = writeln!(out, "            q.fetch_all(pool).await.map_err(|e| format!(\"query `{fn_name}`: {{e}}\" ))");
    let _ = writeln!(out, "        }}");
    let _ = writeln!(out, "    )?;");
    let _ = writeln!(out, "    let total_count: i64 = ::sqlx::Row::try_get(&crow, 0usize).map_err(|e| format!(\"query `{fn_name}` count decode: {{e}}\" ))?;");
    let _ = writeln!(out, "    let total_pages = if total_count <= 0 {{ 0 }} else {{ (total_count + per_page - 1) / per_page }};");
}

fn emit_mysql_plan_hoist(p: &ModelQueryPlan, indent: &str, out: &mut String) {
    for (i, f) in p.fields.iter().enumerate() {
        let _ = writeln!(out, "{indent}let idx_v_{} = {i}usize;", f.name);
    }
    if let Some((_, _, _, ref tfields)) = p.eager_assoc {
        let base = p.fields.len();
        for (i, tf) in tfields.iter().enumerate() {
            let _ = writeln!(out, "{indent}let idx_a_{} = {}usize;", tf.name, base + i);
        }
    }
}

fn emit_mysql_plan_ref_build(p: &ModelQueryPlan, fn_name: &str, indent: &str, out: &mut String) {
    emit_mysql_decode_ref_fields(&p.fields, "v_", fn_name, indent, out);
    emit_sqlx_decrypt_ref_locals(&p.model_table, &p.model_encrypts, &p.fields, "v_", fn_name, indent, out);
    if let Some((ref aname, ref tmodel, ref ttable, ref tfields)) = p.eager_assoc {
        emit_mysql_decode_ref_fields(tfields, "a_", fn_name, indent, out);
        emit_sqlx_decrypt_ref_locals(ttable, &p.eager_encrypts, tfields, "a_", fn_name, indent, out);
        let assoc_pascal = to_pascal(aname);
        let _ = writeln!(out, "{indent}let ref_row = {}With{assoc_pascal}Ref {{", p.spec.model);
        for f in &p.fields {
            let _ = writeln!(out, "{indent}    {}: {},", f.name, mysql_ref_field_val(f, "v_"));
        }
        let _ = writeln!(out, "{indent}    {aname}: {tmodel}Ref {{");
        for tf in tfields {
            let _ = writeln!(out, "{indent}        {}: {},", tf.name, mysql_ref_field_val(tf, "a_"));
        }
        if !fields_have_string(tfields) {
            let _ = writeln!(out, "{indent}        _marker: std::marker::PhantomData,");
        }
        let _ = writeln!(out, "{indent}    }},");
        let _ = writeln!(out, "{indent}}};");
    } else {
        let _ = writeln!(out, "{indent}let ref_row = {}Ref {{", p.spec.model);
        for f in &p.fields {
            let _ = writeln!(out, "{indent}    {}: {},", f.name, mysql_ref_field_val(f, "v_"));
        }
        if !fields_have_string(&p.fields) {
            let _ = writeln!(out, "{indent}    _marker: std::marker::PhantomData,");
        }
        let _ = writeln!(out, "{indent}}};");
    }
}
