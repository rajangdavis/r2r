use crate::emit::{emit_otel_async_close, emit_otel_async_open, rust_str_lit, to_pascal, to_snake};
use crate::emit_model_mysql_ext::{emit_mysql_ext_model_fn, emit_mysql_on_tx_header, emit_mysql_pool_wrapper};
use crate::emit_model_sql::{ModelParamSpec, ModelQueryPlan, SynthesizedSql};
use crate::emit_stream::fields_have_string;
use crate::ir::{RecordFieldSpec, SqlIr};
use crate::model::{model_table, table_to_record_fields, AssocKind, ModelQueryKind, ModelSpec};
use r2r_core::types::ScalarType;
use std::collections::BTreeMap;
use std::fmt::Write as _;

/// Emit `SQL_*_MYSQL` constants for all synthesized model queries.
pub(crate) fn emit_mysql_model_consts(plans: &[ModelQueryPlan], out: &mut String) {
    for p in plans {
        let _ = writeln!(out, "pub const {}_MYSQL: &str = {};", p.primary_sql.const_name, rust_str_lit(&p.primary_sql.mysql_sql));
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

fn mysql_owned_field_expr(f: &RecordFieldSpec, col_expr: &str) -> String {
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
        for f in &fields {
            let expr = mysql_owned_field_expr(f, &rust_str_lit(&f.name));
            let _ = writeln!(out, "        {}: {expr},", f.name);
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
            for f in fields {
                let expr = mysql_owned_field_expr(f, &rust_str_lit(&f.name));
                let _ = writeln!(out, "        {}: {expr},", f.name);
            }
            let _ = writeln!(out, "        {}: {} {{", a.name, tm.name);
            for tf in tfields {
                let alias = format!("{}__{}", a.name, tf.name);
                let expr = mysql_owned_field_expr(tf, &rust_str_lit(&alias));
                let _ = writeln!(out, "            {}: {expr},", tf.name);
            }
            let _ = writeln!(out, "        }},");
            let _ = writeln!(out, "    }})");
            let _ = writeln!(out, "}}");
            let _ = writeln!(out);
        }
    }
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
    let ty_map: BTreeMap<&str, (ScalarType, bool)> = args
        .iter()
        .map(|a| (a.name.as_str(), (a.ty, a.optional)))
        .collect();
    let _ = write!(out, "    let q = ::sqlx::query({const_name})");
    for name in order {
        if let Some((_, custom)) = extra.iter().find(|(k, _)| *k == name.as_str()) {
            let _ = write!(out, ".bind({custom})");
            continue;
        }
        match ty_map.get(name.as_str()) {
            Some((ScalarType::String, false)) => { let _ = write!(out, ".bind(params.{name}.as_str())"); }
            Some((ScalarType::String, true)) => { let _ = write!(out, ".bind(params.{name}.as_deref())"); }
            _ => { let _ = write!(out, ".bind(params.{name})"); }
        }
    }
    let _ = writeln!(out, ";");
}

/// Emit all typed async MySQL `*_on_tx` and pool functions for synthesized `ModelQueryPlan`s.
pub(crate) fn emit_mysql_model_fns(
    plans: &[ModelQueryPlan],
    enable_otel: bool,
    out: &mut String,
) {
    for p in plans {
        let fn_name = &p.spec.fn_name;
        let prim_c = format!("{}_MYSQL", p.primary_sql.const_name);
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
                emit_mysql_on_tx_header(fn_name, &params_sig, "i64", out);
                emit_mysql_plan_bind(&prim_c, args, &p.primary_sql.mysql_order, &[], out);
                let _ = writeln!(out, "    let row = q.fetch_one(exec).await.map_err(|e| format!(\"query `{fn_name}`: {{e}}\"))?;");
                let _ = writeln!(out, "    ::sqlx::Row::try_get::<i64, _>(&row, 0usize).map_err(|e| format!(\"query `{fn_name}` decode: {{e}}\"))");
                let _ = writeln!(out, "}}");
                let _ = writeln!(out);
                emit_mysql_pool_wrapper(fn_name, &params_sig, params_arg, "i64", enable_otel, out);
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
                emit_mysql_pool_wrapper(fn_name, &params_sig, params_arg, &ret_ty, enable_otel, out);

                let _ = writeln!(out, "pub async fn with_{fn_name}_ref<R, F>(handle: &DbHandle{params_sig}, f: F) -> Result<Option<R>, String>");
                let _ = writeln!(out, "where F: FnOnce(&{ref_ty}<'_>) -> Result<R, String> {{");
                emit_otel_async_open(out, "Option<R>", enable_otel);
                emit_mysql_plan_bind(&prim_c, args, &p.primary_sql.mysql_order, &[], out);
                let _ = writeln!(out, "    match q.fetch_optional(&handle.pool).await.map_err(|e| format!(\"query `{fn_name}`: {{e}}\"))? {{");
                let _ = writeln!(out, "        None => Ok(None),");
                let _ = writeln!(out, "        Some(ref row) => {{");
                let _ = writeln!(out, "            let cols = ::sqlx::Row::columns(row);");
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
                if *reverse_rows {
                    let _ = writeln!(out, "    let mut out = rows.iter().map({dec_fn}).collect::<Result<Vec<_>, _>>().map_err(|e| format!(\"query `{fn_name}` decode: {{e}}\"))?;");
                    let _ = writeln!(out, "    out.reverse();");
                    let _ = writeln!(out, "    Ok(out)");
                } else {
                    let _ = writeln!(out, "    rows.iter().map({dec_fn}).collect::<Result<Vec<_>, _>>().map_err(|e| format!(\"query `{fn_name}` decode: {{e}}\"))");
                }
                let _ = writeln!(out, "}}");
                let _ = writeln!(out);
                emit_mysql_pool_wrapper(fn_name, &params_sig, params_arg, &ret_ty, enable_otel, out);

                let _ = writeln!(out, "pub async fn for_each_{fn_name}_ref<F>(handle: &DbHandle{params_sig}, mut f: F) -> Result<(), String>");
                let _ = writeln!(out, "where F: FnMut(&{ref_ty}<'_>) -> Result<(), String> {{");
                emit_otel_async_open(out, "()", enable_otel);
                emit_mysql_plan_bind(&prim_c, args, &p.primary_sql.mysql_order, &[], out);
                let _ = writeln!(out, "    let rows = q.fetch_all(&handle.pool).await.map_err(|e| format!(\"query `{fn_name}`: {{e}}\"))?;");
                let _ = writeln!(out, "    if !rows.is_empty() {{");
                let _ = writeln!(out, "        let cols = ::sqlx::Row::columns(&rows[0]);");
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
                let _ = writeln!(out, "#[allow(dead_code)]");
                let _ = writeln!(out, "pub async fn {fn_name}_on_tx(conn: &mut ::sqlx::mysql::MySqlConnection{params_sig}, page: i64, per_page: i64) -> Result<Page<{row_ty}>, String> {{");
                let _ = writeln!(out, "    let current_page = page.max(1);");
                let _ = writeln!(out, "    let per_page = per_page.clamp(1, 1000);");
                let _ = writeln!(out, "    let offset = (current_page - 1).saturating_mul(per_page);");
                emit_mysql_plan_bind(&count_c, args, &sec.mysql_order, &[], out);
                let _ = writeln!(out, "    let crow = q.fetch_one(&mut *conn).await.map_err(|e| format!(\"query `{fn_name}` count: {{e}}\"))?;");
                let _ = writeln!(out, "    let total_count: i64 = ::sqlx::Row::try_get(&crow, 0usize).map_err(|e| format!(\"query `{fn_name}` count decode: {{e}}\"))?;");
                let _ = writeln!(out, "    let total_pages = if total_count <= 0 {{ 0 }} else {{ (total_count + per_page - 1) / per_page }};");
                emit_mysql_plan_bind(&prim_c, args, &p.primary_sql.mysql_order, &[("limit", "per_page"), ("offset", "offset")], out);
                let _ = writeln!(out, "    let rows = q.fetch_all(&mut *conn).await.map_err(|e| format!(\"query `{fn_name}`: {{e}}\"))?;");
                let _ = writeln!(out, "    let items = rows.iter().map({dec_fn}).collect::<Result<Vec<_>, _>>().map_err(|e| format!(\"query `{fn_name}` decode: {{e}}\"))?;");
                let _ = writeln!(out, "    Ok(Page {{ items, meta: PageMeta {{ current_page, per_page, total_count, total_pages }} }})");
                let _ = writeln!(out, "}}");
                let _ = writeln!(out);

                let _ = writeln!(out, "pub async fn {fn_name}(handle: &DbHandle{params_sig}, page: i64, per_page: i64) -> Result<Page<{row_ty}>, String> {{");
                emit_otel_async_open(out, &format!("Page<{row_ty}>"), enable_otel);
                let _ = writeln!(out, "    let mut conn = handle.pool.acquire().await.map_err(|e| format!(\"acquire `{fn_name}`: {{e}}\"))?;");
                let _ = writeln!(out, "    {fn_name}_on_tx(&mut *conn{params_arg}, page, per_page).await");
                emit_otel_async_close(out, "mysql", fn_name, enable_otel);
                let _ = writeln!(out, "}}");
                let _ = writeln!(out);

                let _ = writeln!(out, "pub async fn for_each_{fn_name}_ref<F>(handle: &DbHandle{params_sig}, page: i64, per_page: i64, mut f: F) -> Result<PageMeta, String>");
                let _ = writeln!(out, "where F: FnMut(&{ref_ty}<'_>) -> Result<(), String> {{");
                emit_otel_async_open(out, "PageMeta", enable_otel);
                let _ = writeln!(out, "    let current_page = page.max(1);");
                let _ = writeln!(out, "    let per_page = per_page.clamp(1, 1000);");
                let _ = writeln!(out, "    let offset = (current_page - 1).saturating_mul(per_page);");
                emit_mysql_plan_bind(&count_c, args, &sec.mysql_order, &[], out);
                let _ = writeln!(out, "    let crow = q.fetch_one(&handle.pool).await.map_err(|e| format!(\"query `{fn_name}` count: {{e}}\"))?;");
                let _ = writeln!(out, "    let total_count: i64 = ::sqlx::Row::try_get(&crow, 0usize).map_err(|e| format!(\"query `{fn_name}` count decode: {{e}}\"))?;");
                let _ = writeln!(out, "    let total_pages = if total_count <= 0 {{ 0 }} else {{ (total_count + per_page - 1) / per_page }};");
                emit_mysql_plan_bind(&prim_c, args, &p.primary_sql.mysql_order, &[("limit", "per_page"), ("offset", "offset")], out);
                let _ = writeln!(out, "    let rows = q.fetch_all(&handle.pool).await.map_err(|e| format!(\"query `{fn_name}`: {{e}}\"))?;");
                let _ = writeln!(out, "    if !rows.is_empty() {{");
                let _ = writeln!(out, "        let cols = ::sqlx::Row::columns(&rows[0]);");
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
                emit_mysql_includes_fn(p, &prim_c, &params_sig, params_arg, args, enable_otel, out);
            }
            ModelQueryKind::GroupHaving { .. } => {
                let (row_name, row_fields) = p.group_row_struct.as_ref().expect("group row struct");
                let ret_ty = format!("Vec<{row_name}>");
                emit_mysql_on_tx_header(fn_name, &params_sig, &ret_ty, out);
                emit_mysql_plan_bind(&prim_c, args, &p.primary_sql.mysql_order, &[], out);
                let _ = writeln!(out, "    let rows = q.fetch_all(exec).await.map_err(|e| format!(\"query `{fn_name}`: {{e}}\"))?;");
                let _ = writeln!(out, "    rows.iter().map(|row| Ok::<_, ::sqlx::Error>({row_name} {{");
                for f in row_fields {
                    let expr = mysql_owned_field_expr(f, &rust_str_lit(&f.name));
                    let _ = writeln!(out, "        {}: {expr},", f.name);
                }
                let _ = writeln!(out, "    }})).collect::<Result<Vec<_>, _>>().map_err(|e| format!(\"query `{fn_name}` decode: {{e}}\"))");
                let _ = writeln!(out, "}}");
                let _ = writeln!(out);
                emit_mysql_pool_wrapper(fn_name, &params_sig, params_arg, &ret_ty, enable_otel, out);
            }
            ModelQueryKind::UpsertAll { columns, .. } => {
                let f_map: BTreeMap<&str, &RecordFieldSpec> = p.fields.iter().map(|f| (f.name.as_str(), f)).collect();
                let _ = writeln!(out, "#[allow(dead_code)]");
                let _ = writeln!(out, "pub async fn {fn_name}_on_tx(conn: &mut ::sqlx::mysql::MySqlConnection, items: &[{}]) -> Result<u64, String> {{", p.spec.model);
                let _ = writeln!(out, "    if items.is_empty() {{ return Ok(0); }}");
                let _ = writeln!(out, "    let mut total = 0u64;");
                let _ = writeln!(out, "    for item in items {{");
                let _ = write!(out, "        let q = ::sqlx::query({prim_c})");
                for c in columns {
                    match f_map.get(c.as_str()).map(|f| (f.ty, f.optional)) {
                        Some((ScalarType::String, false)) => { let _ = write!(out, ".bind(item.{c}.as_str())"); }
                        Some((ScalarType::String, true)) => { let _ = write!(out, ".bind(item.{c}.as_deref())"); }
                        _ => { let _ = write!(out, ".bind(item.{c})"); }
                    }
                }
                let _ = writeln!(out, ";");
                let _ = writeln!(out, "        let done = q.execute(&mut *conn).await.map_err(|e| format!(\"upsert `{fn_name}`: {{e}}\"))?;");
                let _ = writeln!(out, "        total += done.rows_affected();");
                let _ = writeln!(out, "    }}");
                let _ = writeln!(out, "    Ok(total)");
                let _ = writeln!(out, "}}");
                let _ = writeln!(out);
                let _ = writeln!(out, "pub async fn {fn_name}(handle: &DbHandle, items: &[{}]) -> Result<u64, String> {{", p.spec.model);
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
                emit_mysql_ext_model_fn(p, &prim_c, &params_sig, params_arg, args, enable_otel, out);
            }
        }
    }
}

fn emit_mysql_includes_fn(
    p: &ModelQueryPlan,
    prim_c: &str,
    params_sig: &str,
    params_arg: &str,
    args: &[ModelParamSpec],
    enable_otel: bool,
    out: &mut String,
) {
    let Some((kind, ref aname, ref tmodel, ref ttable, ref fk, ref tfields)) = p.includes_assoc else { return; };
    let fn_name = &p.spec.fn_name;
    let assoc_pascal = to_pascal(aname);
    let ret_item = format!("{}With{assoc_pascal}", p.spec.model);
    let child_cols: Vec<&str> = tfields.iter().map(|f| f.name.as_str()).collect();
    let _ = writeln!(out, "#[allow(dead_code)]");
    let _ = writeln!(out, "pub async fn {fn_name}_on_tx(conn: &mut ::sqlx::mysql::MySqlConnection{params_sig}) -> Result<Vec<{ret_item}>, String> {{");
    emit_mysql_plan_bind(prim_c, args, &p.primary_sql.mysql_order, &[], out);
    let _ = writeln!(out, "    let prows = q.fetch_all(&mut *conn).await.map_err(|e| format!(\"query `{fn_name}`: {{e}}\"))?;");
    let _ = writeln!(out, "    let parents = prows.iter().map(decode_model_{}).collect::<Result<Vec<_>, _>>().map_err(|e| format!(\"query `{fn_name}` decode: {{e}}\"))?;", to_snake(&p.spec.model));
    let _ = writeln!(out, "    if parents.is_empty() {{ return Ok(Vec::new()); }}");
    let key_expr = match kind {
        AssocKind::HasMany | AssocKind::HasOne => format!("p.{}", p.pk_col),
        AssocKind::BelongsTo => format!("p.{fk}"),
    };
    let where_col = match kind {
        AssocKind::HasMany | AssocKind::HasOne => fk.as_str(),
        AssocKind::BelongsTo => "id",
    };
    let _ = writeln!(out, "    let mut ids = Vec::with_capacity(parents.len());");
    let _ = writeln!(out, "    for p in &parents {{ if !ids.contains(&{key_expr}) {{ ids.push({key_expr}); }} }}");
    let _ = writeln!(out, "    let mut in_sql = String::from({});", rust_str_lit(&format!("SELECT {} FROM {ttable} WHERE {where_col} IN (", child_cols.join(", "))));
    let _ = writeln!(out, "    for i in 0..ids.len() {{ if i > 0 {{ in_sql.push_str(\", \"); }} in_sql.push('?'); }}");
    let _ = writeln!(out, "    in_sql.push(')');");
    let _ = writeln!(out, "    let mut cq = ::sqlx::query(::sqlx::AssertSqlSafe(in_sql));");
    let _ = writeln!(out, "    for id in &ids {{ cq = cq.bind(*id); }}");
    let _ = writeln!(out, "    let crows = cq.fetch_all(&mut *conn).await.map_err(|e| format!(\"query `{fn_name}` preload: {{e}}\"))?;");
    let _ = writeln!(out, "    let children = crows.iter().map(decode_model_{}).collect::<Result<Vec<_>, _>>().map_err(|e| format!(\"query `{fn_name}` preload decode: {{e}}\"))?;", to_snake(tmodel));
    match kind {
        AssocKind::HasMany => {
            let _ = writeln!(out, "    let mut grouped: std::collections::HashMap<_, Vec<{tmodel}>> = std::collections::HashMap::new();");
            let _ = writeln!(out, "    for c in children {{ grouped.entry(c.{fk}).or_default().push(c); }}");
            let _ = writeln!(out, "    let mut out = Vec::with_capacity(parents.len());");
            let _ = writeln!(out, "    for p in parents {{");
            let _ = writeln!(out, "        let ch = grouped.remove(&p.{}).unwrap_or_default();", p.pk_col);
            let _ = writeln!(out, "        out.push({ret_item} {{");
            for f in &p.fields { let _ = writeln!(out, "            {}: p.{},", f.name, f.name); }
            let _ = writeln!(out, "            {aname}: ch,");
            let _ = writeln!(out, "        }});");
            let _ = writeln!(out, "    }}");
            let _ = writeln!(out, "    Ok(out)");
        }
        AssocKind::HasOne => {
            let _ = writeln!(out, "    let mut by_fk: std::collections::HashMap<_, {tmodel}> = std::collections::HashMap::new();");
            let _ = writeln!(out, "    for c in children {{ by_fk.entry(c.{fk}).or_insert(c); }}");
            let _ = writeln!(out, "    let mut out = Vec::with_capacity(parents.len());");
            let _ = writeln!(out, "    for p in parents {{");
            let _ = writeln!(out, "        let child = by_fk.remove(&p.{});", p.pk_col);
            let _ = writeln!(out, "        out.push({ret_item} {{");
            for f in &p.fields { let _ = writeln!(out, "            {}: p.{},", f.name, f.name); }
            let _ = writeln!(out, "            {aname}: child,");
            let _ = writeln!(out, "        }});");
            let _ = writeln!(out, "    }}");
            let _ = writeln!(out, "    Ok(out)");
        }
        AssocKind::BelongsTo => {
            let _ = writeln!(out, "    let mut by_id: std::collections::HashMap<_, {tmodel}> = std::collections::HashMap::new();");
            let _ = writeln!(out, "    for c in children {{ by_id.insert(c.id, c); }}");
            let _ = writeln!(out, "    let mut out = Vec::with_capacity(parents.len());");
            let _ = writeln!(out, "    for p in parents {{");
            let _ = writeln!(out, "        let target = by_id.get(&p.{fk}).cloned().ok_or_else(|| format!(\"missing `{aname}` for fk={{}}\", p.{fk}))?;");
            let _ = writeln!(out, "        out.push({ret_item} {{");
            for f in &p.fields { let _ = writeln!(out, "            {}: p.{},", f.name, f.name); }
            let _ = writeln!(out, "            {aname}: target,");
            let _ = writeln!(out, "        }});");
            let _ = writeln!(out, "    }}");
            let _ = writeln!(out, "    Ok(out)");
        }
    }
    let _ = writeln!(out, "}}");
    let _ = writeln!(out);
    let _ = writeln!(out, "pub async fn {fn_name}(handle: &DbHandle{params_sig}) -> Result<Vec<{ret_item}>, String> {{");
    emit_otel_async_open(out, &format!("Vec<{ret_item}>"), enable_otel);
    let _ = writeln!(out, "    let mut conn = handle.pool.acquire().await.map_err(|e| format!(\"acquire `{fn_name}`: {{e}}\"))?;");
    let _ = writeln!(out, "    {fn_name}_on_tx(&mut *conn{params_arg}).await");
    emit_otel_async_close(out, "mysql", fn_name, enable_otel);
    let _ = writeln!(out, "}}");
    let _ = writeln!(out);
}

fn emit_mysql_plan_hoist(p: &ModelQueryPlan, indent: &str, out: &mut String) {
    emit_mysql_hoist_ordinals(&p.fields, "", "v_", indent, out);
    if let Some((ref aname, _, _, ref tfields)) = p.eager_assoc {
        emit_mysql_hoist_ordinals(tfields, &format!("{aname}__"), "a_", indent, out);
    }
}

fn emit_mysql_plan_ref_build(p: &ModelQueryPlan, fn_name: &str, indent: &str, out: &mut String) {
    emit_mysql_decode_ref_fields(&p.fields, "v_", fn_name, indent, out);
    if let Some((ref aname, ref tmodel, _, ref tfields)) = p.eager_assoc {
        emit_mysql_decode_ref_fields(tfields, "a_", fn_name, indent, out);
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
