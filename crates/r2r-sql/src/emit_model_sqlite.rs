use crate::emit::{emit_otel_sync_close, emit_otel_sync_open, rust_str_lit, to_pascal, to_snake};
use crate::emit_model_sql::{ModelParamSpec, ModelQueryPlan, SynthesizedSql};
use crate::emit_model_sqlite_ext::{emit_sqlite_async_wrapper, emit_sqlite_ext_model_fn};
use crate::emit_stream::{emit_sqlite_tuple_bind_exprs, fields_have_string};
use crate::ir::{RecordFieldSpec, SqlIr};
use crate::model::{model_table, table_to_record_fields, AssocKind, ModelQueryKind, ModelSpec};
use r2r_core::types::ScalarType;
use std::collections::BTreeMap;
use std::fmt::Write as _;

/// Emit `SQL_*_SQLITE` constants for all synthesized model queries.
pub(crate) fn emit_sqlite_model_consts(plans: &[ModelQueryPlan], out: &mut String) {
    for p in plans {
        let _ = writeln!(out, "pub const {}_SQLITE: &str = {};", p.primary_sql.const_name, rust_str_lit(&p.primary_sql.sqlite_sql));
        if let Some(ref sec) = p.secondary_sql {
            let _ = writeln!(out, "pub const {}_SQLITE: &str = {};", sec.const_name, rust_str_lit(&sec.sqlite_sql));
        }
        for ex in &p.extra_sqls {
            let _ = writeln!(out, "pub const {}_SQLITE: &str = {};", ex.const_name, rust_str_lit(&ex.sqlite_sql));
        }
    }
    if !plans.is_empty() {
        let _ = writeln!(out);
    }
}

/// Emit `prepare_all_queries` checks for all synthesized model queries against SQLite.
pub(crate) fn emit_sqlite_model_prepares(plans: &[ModelQueryPlan], out: &mut String) {
    for p in plans {
        emit_sqlite_prepare_one(&p.primary_sql, out);
        if let Some(ref sec) = p.secondary_sql {
            emit_sqlite_prepare_one(sec, out);
        }
        for ex in &p.extra_sqls {
            emit_sqlite_prepare_one(ex, out);
        }
    }
}

fn emit_sqlite_prepare_one(s: &SynthesizedSql, out: &mut String) {
    let c = format!("{}_SQLITE", s.const_name);
    if s.expected_columns.is_empty() {
        let _ = writeln!(out, "        let _ = conn.prepare({c}).map_err(|e| format!(\"prepare model query `{}`: {{e}}\"))?;", s.query_name);
    } else {
        let _ = writeln!(out, "        {{");
        let _ = writeln!(out, "            let stmt = conn.prepare({c}).map_err(|e| format!(\"prepare model query `{}`: {{e}}\"))?;", s.query_name);
        let _ = writeln!(out, "            let cols: Vec<&str> = stmt.column_names().into_iter().collect();");
        for col in &s.expected_columns {
            let _ = writeln!(out, "            if !cols.iter().any(|c| *c == {}) {{", rust_str_lit(col));
            let _ = writeln!(out, "                return Err(\"model query `{}` missing column `{col}`\".to_string());", s.query_name);
            let _ = writeln!(out, "            }}");
        }
        let _ = writeln!(out, "        }}");
    }
}

/// Emit SQLite row decoders for every `ModelSpec` and its `belongs_to` joined composites.
pub(crate) fn emit_sqlite_model_decoders(ir: &SqlIr, out: &mut String) {
    let model_map: BTreeMap<&str, &ModelSpec> = ir.models.iter().map(|m| (m.name.as_str(), m)).collect();
    let mut fields_map: BTreeMap<&str, Vec<RecordFieldSpec>> = BTreeMap::new();
    for m in &ir.models {
        let fields = model_table(m, ir.schema.as_ref()).map(table_to_record_fields).unwrap_or_default();
        let row_param = if fields.is_empty() { "_row" } else { "row" };
        let _ = writeln!(out, "#[allow(dead_code)]");
        let _ = writeln!(out, "fn decode_model_{}({row_param}: &::rusqlite::Row<'_>) -> ::rusqlite::Result<{}> {{", to_snake(&m.name), m.name);
        let _ = writeln!(out, "    Ok({} {{", m.name);
        for f in &fields {
            let _ = writeln!(out, "        {}: row.get::<_, {}>({})?,", f.name, f.rust_type(), rust_str_lit(&f.name));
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
            let _ = writeln!(out, "fn decode_model_{}_with_{}(row: &::rusqlite::Row<'_>) -> ::rusqlite::Result<{}With{assoc_pascal}> {{", to_snake(&m.name), a.name, m.name);
            let _ = writeln!(out, "    Ok({}With{assoc_pascal} {{", m.name);
            for f in fields {
                let _ = writeln!(out, "        {}: row.get::<_, {}>({})?,", f.name, f.rust_type(), rust_str_lit(&f.name));
            }
            let _ = writeln!(out, "        {}: {} {{", a.name, tm.name);
            for tf in tfields {
                let alias = format!("{}__{}", a.name, tf.name);
                let _ = writeln!(out, "            {}: row.get::<_, {}>({})?,", tf.name, tf.rust_type(), rust_str_lit(&alias));
            }
            let _ = writeln!(out, "        }},");
            let _ = writeln!(out, "    }})");
            let _ = writeln!(out, "}}");
            let _ = writeln!(out);
        }
    }
}

/// Emit hoisted column-index bindings from `stmt` for SQLite zero-copy streaming.
pub(crate) fn emit_sqlite_hoist_indices(
    fields: &[RecordFieldSpec],
    col_prefix: &str,
    var_prefix: &str,
    qname: &str,
    indent: &str,
    out: &mut String,
) {
    for f in fields {
        let cname = format!("{col_prefix}{}", f.name);
        let _ = writeln!(
            out,
            "{indent}let idx_{var_prefix}{} = stmt.column_index({}).map_err(|e| format!(\"query `{qname}` col `{cname}`: {{e}}\" ))?;",
            f.name,
            rust_str_lit(&cname)
        );
    }
}

/// Emit zero-copy borrowed field decodes from a SQLite `row` using hoisted indices.
pub(crate) fn emit_sqlite_decode_ref_fields(
    fields: &[RecordFieldSpec],
    var_prefix: &str,
    qname: &str,
    indent: &str,
    out: &mut String,
) {
    for f in fields {
        let vname = format!("{var_prefix}{}", f.name);
        let idx_name = format!("idx_{vname}");
        match (f.ty, f.optional) {
            (ScalarType::String, false) => {
                let _ = writeln!(
                    out,
                    "{indent}let {vname} = row.get_ref({idx_name}).map_err(|e| format!(\"query `{qname}` col `{}`: {{e}}\" ))?.as_str().map_err(|e| format!(\"query `{qname}` col `{}`: {{e}}\" ))?;",
                    f.name, f.name
                );
            }
            (ScalarType::String, true) => {
                let _ = writeln!(
                    out,
                    "{indent}let {vname} = match row.get_ref({idx_name}).map_err(|e| format!(\"query `{qname}` col `{}`: {{e}}\" ))? {{ ::rusqlite::types::ValueRef::Null => None, _v => Some(_v.as_str().map_err(|e| format!(\"query `{qname}` col `{}`: {{e}}\" ))?) }};",
                    f.name, f.name
                );
            }
            _ => {
                let _ = writeln!(
                    out,
                    "{indent}let {vname} = row.get::<_, {}>({idx_name}).map_err(|e| format!(\"query `{qname}` col `{}`: {{e}}\" ))?;",
                    f.rust_type(), f.name
                );
            }
        }
    }
}

/// Emit struct literal fields for `<Name>Ref` from decoded local variables.
pub(crate) fn emit_sqlite_ref_struct_literal(
    struct_name: &str,
    fields: &[RecordFieldSpec],
    var_prefix: &str,
    indent: &str,
    out: &mut String,
) {
    let _ = writeln!(out, "{indent}{struct_name}Ref {{");
    for f in fields {
        let _ = writeln!(out, "{indent}    {}: {var_prefix}{},", f.name, f.name);
    }
    if !fields_have_string(fields) {
        let _ = writeln!(out, "{indent}    _marker: std::marker::PhantomData,");
    }
    let _ = writeln!(out, "{indent}}}");
}

pub(crate) fn bind_exprs_from_plan(
    args: &[ModelParamSpec],
    order: &[String],
    extra: &[(&str, &str)],
) -> Vec<String> {
    let ty_map: BTreeMap<&str, (ScalarType, bool)> = args
        .iter()
        .map(|a| (a.name.as_str(), (a.ty, a.optional)))
        .collect();
    order
        .iter()
        .map(|name| {
            if let Some((_, custom)) = extra.iter().find(|(k, _)| *k == name.as_str()) {
                return (*custom).to_string();
            }
            match ty_map.get(name.as_str()) {
                Some((ScalarType::String, false)) => format!("params.{name}.as_str()"),
                Some((ScalarType::String, true)) => format!("params.{name}.as_deref()"),
                _ => format!("params.{name}"),
            }
        })
        .collect()
}

/// Emit all typed sync `*_on_conn` and async SQLite functions for synthesized `ModelQueryPlan`s.
pub(crate) fn emit_sqlite_model_fns(
    plans: &[ModelQueryPlan],
    enable_otel: bool,
    out: &mut String,
) {
    for p in plans {
        let fn_name = &p.spec.fn_name;
        let prim_c = format!("{}_SQLITE", p.primary_sql.const_name);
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
                let _ = writeln!(out, "#[allow(dead_code)]");
                let _ = writeln!(out, "pub fn {fn_name}_on_conn(conn: &::rusqlite::Connection{params_sig}) -> Result<i64, String> {{");
                let _ = writeln!(out, "    let mut stmt = conn.prepare_cached({prim_c}).map_err(|e| format!(\"prepare `{fn_name}`: {{e}}\"))?;");
                let exprs = bind_exprs_from_plan(args, &p.primary_sql.sqlite_order, &[]);
                emit_sqlite_tuple_bind_exprs(&exprs, "    ", out);
                let _ = writeln!(out, "    stmt.query_row(bound, |row| row.get::<_, i64>(0)).map_err(|e| format!(\"query `{fn_name}`: {{e}}\"))");
                let _ = writeln!(out, "}}");
                let _ = writeln!(out);
                emit_sqlite_async_wrapper(fn_name, &params_sig, params_arg, "i64", "lock_reader", enable_otel, out);
            }
            ModelQueryKind::Find { .. } => {
                let exprs = bind_exprs_from_plan(args, &p.primary_sql.sqlite_order, &[]);
                let _ = writeln!(out, "#[allow(dead_code)]");
                let _ = writeln!(out, "pub fn {fn_name}_on_conn(conn: &::rusqlite::Connection{params_sig}) -> Result<Option<{row_ty}>, String> {{");
                let _ = writeln!(out, "    let mut stmt = conn.prepare_cached({prim_c}).map_err(|e| format!(\"prepare `{fn_name}`: {{e}}\"))?;");
                emit_sqlite_tuple_bind_exprs(&exprs, "    ", out);
                let _ = writeln!(out, "    match stmt.query_row(bound, {dec_fn}) {{");
                let _ = writeln!(out, "        Ok(v) => Ok(Some(v)),");
                let _ = writeln!(out, "        Err(::rusqlite::Error::QueryReturnedNoRows) => Ok(None),");
                let _ = writeln!(out, "        Err(e) => Err(format!(\"query `{fn_name}`: {{e}}\")),");
                let _ = writeln!(out, "    }}");
                let _ = writeln!(out, "}}");
                let _ = writeln!(out);
                emit_sqlite_async_wrapper(fn_name, &params_sig, params_arg, &format!("Option<{row_ty}>"), "lock_reader", enable_otel, out);

                let _ = writeln!(out, "pub async fn with_{fn_name}_ref<R, F>(handle: &DbHandle{params_sig}, f: F) -> Result<Option<R>, String>");
                let _ = writeln!(out, "where F: FnOnce(&{ref_ty}<'_>) -> Result<R, String> {{");
                emit_otel_sync_open(out, "Option<R>", enable_otel);
                let _ = writeln!(out, "    let conn = handle.lock_reader()?;");
                let _ = writeln!(out, "    let mut stmt = conn.prepare_cached({prim_c}).map_err(|e| format!(\"prepare `{fn_name}`: {{e}}\"))?;");
                emit_sqlite_plan_hoist(p, fn_name, "    ", out);
                emit_sqlite_tuple_bind_exprs(&exprs, "    ", out);
                let _ = writeln!(out, "    let mut rows = stmt.query(bound).map_err(|e| format!(\"query `{fn_name}`: {{e}}\"))?;");
                let _ = writeln!(out, "    let Some(row) = rows.next().map_err(|e| format!(\"query `{fn_name}` row: {{e}}\"))? else {{ return Ok(None); }};");
                emit_sqlite_plan_ref_build(p, fn_name, "    ", out);
                let _ = writeln!(out, "    f(&ref_row).map(Some)");
                emit_otel_sync_close(out, &format!("with_{fn_name}_ref"), enable_otel);
                let _ = writeln!(out, "}}");
                let _ = writeln!(out);
            }
            ModelQueryKind::List { reverse_rows, .. } => {
                let exprs = bind_exprs_from_plan(args, &p.primary_sql.sqlite_order, &[]);
                let _ = writeln!(out, "#[allow(dead_code)]");
                let _ = writeln!(out, "pub fn {fn_name}_on_conn(conn: &::rusqlite::Connection{params_sig}) -> Result<Vec<{row_ty}>, String> {{");
                let _ = writeln!(out, "    let mut stmt = conn.prepare_cached({prim_c}).map_err(|e| format!(\"prepare `{fn_name}`: {{e}}\"))?;");
                emit_sqlite_tuple_bind_exprs(&exprs, "    ", out);
                let _ = writeln!(out, "    let rows = stmt.query_map(bound, {dec_fn}).map_err(|e| format!(\"query `{fn_name}`: {{e}}\"))?;");
                let _ = writeln!(out, "    let mut out = Vec::new();");
                let _ = writeln!(out, "    for item in rows {{ out.push(item.map_err(|e| format!(\"query `{fn_name}` row: {{e}}\"))?); }}");
                if *reverse_rows {
                    let _ = writeln!(out, "    out.reverse();");
                }
                let _ = writeln!(out, "    Ok(out)");
                let _ = writeln!(out, "}}");
                let _ = writeln!(out);
                emit_sqlite_async_wrapper(fn_name, &params_sig, params_arg, &format!("Vec<{row_ty}>"), "lock_reader", enable_otel, out);

                let _ = writeln!(out, "pub async fn for_each_{fn_name}_ref<F>(handle: &DbHandle{params_sig}, mut f: F) -> Result<(), String>");
                let _ = writeln!(out, "where F: FnMut(&{ref_ty}<'_>) -> Result<(), String> {{");
                emit_otel_sync_open(out, "()", enable_otel);
                let _ = writeln!(out, "    let conn = handle.lock_reader()?;");
                let _ = writeln!(out, "    let mut stmt = conn.prepare_cached({prim_c}).map_err(|e| format!(\"prepare `{fn_name}`: {{e}}\"))?;");
                emit_sqlite_plan_hoist(p, fn_name, "    ", out);
                emit_sqlite_tuple_bind_exprs(&exprs, "    ", out);
                let _ = writeln!(out, "    let mut rows = stmt.query(bound).map_err(|e| format!(\"query `{fn_name}`: {{e}}\"))?;");
                let _ = writeln!(out, "    while let Some(row) = rows.next().map_err(|e| format!(\"query `{fn_name}` row: {{e}}\"))? {{");
                emit_sqlite_plan_ref_build(p, fn_name, "        ", out);
                let _ = writeln!(out, "        f(&ref_row)?;");
                let _ = writeln!(out, "    }}");
                let _ = writeln!(out, "    Ok(())");
                emit_otel_sync_close(out, &format!("for_each_{fn_name}_ref"), enable_otel);
                let _ = writeln!(out, "}}");
                let _ = writeln!(out);
            }
            ModelQueryKind::Paginate { .. } => {
                let sec = p.secondary_sql.as_ref().expect("paginate count SQL");
                let count_c = format!("{}_SQLITE", sec.const_name);
                let count_exprs = bind_exprs_from_plan(args, &sec.sqlite_order, &[]);
                let page_exprs = bind_exprs_from_plan(args, &p.primary_sql.sqlite_order, &[("limit", "per_page"), ("offset", "offset")]);

                let _ = writeln!(out, "#[allow(dead_code)]");
                let _ = writeln!(out, "pub fn {fn_name}_on_conn(conn: &::rusqlite::Connection{params_sig}, page: i64, per_page: i64) -> Result<Page<{row_ty}>, String> {{");
                let _ = writeln!(out, "    let current_page = page.max(1);");
                let _ = writeln!(out, "    let per_page = per_page.clamp(1, 1000);");
                let _ = writeln!(out, "    let offset = (current_page - 1).saturating_mul(per_page);");
                let _ = writeln!(out, "    let total_count: i64 = {{");
                let _ = writeln!(out, "        let mut cstmt = conn.prepare_cached({count_c}).map_err(|e| format!(\"prepare `{fn_name}` count: {{e}}\"))?;");
                emit_sqlite_tuple_bind_exprs(&count_exprs, "        ", out);
                let _ = writeln!(out, "        cstmt.query_row(bound, |row| row.get::<_, i64>(0)).map_err(|e| format!(\"query `{fn_name}` count: {{e}}\"))?");
                let _ = writeln!(out, "    }};");
                let _ = writeln!(out, "    let total_pages = if total_count <= 0 {{ 0 }} else {{ (total_count + per_page - 1) / per_page }};");
                let _ = writeln!(out, "    let mut stmt = conn.prepare_cached({prim_c}).map_err(|e| format!(\"prepare `{fn_name}`: {{e}}\"))?;");
                emit_sqlite_tuple_bind_exprs(&page_exprs, "    ", out);
                let _ = writeln!(out, "    let rows = stmt.query_map(bound, {dec_fn}).map_err(|e| format!(\"query `{fn_name}`: {{e}}\"))?;");
                let _ = writeln!(out, "    let mut items = Vec::new();");
                let _ = writeln!(out, "    for item in rows {{ items.push(item.map_err(|e| format!(\"query `{fn_name}` row: {{e}}\"))?); }}");
                let _ = writeln!(out, "    Ok(Page {{ items, meta: PageMeta {{ current_page, per_page, total_count, total_pages }} }})");
                let _ = writeln!(out, "}}");
                let _ = writeln!(out);

                let _ = writeln!(out, "pub async fn {fn_name}(handle: &DbHandle{params_sig}, page: i64, per_page: i64) -> Result<Page<{row_ty}>, String> {{");
                emit_otel_sync_open(out, &format!("Page<{row_ty}>"), enable_otel);
                let _ = writeln!(out, "    let conn = handle.lock_reader()?;");
                let _ = writeln!(out, "    {fn_name}_on_conn(&conn{params_arg}, page, per_page)");
                emit_otel_sync_close(out, fn_name, enable_otel);
                let _ = writeln!(out, "}}");
                let _ = writeln!(out);

                let _ = writeln!(out, "pub async fn for_each_{fn_name}_ref<F>(handle: &DbHandle{params_sig}, page: i64, per_page: i64, mut f: F) -> Result<PageMeta, String>");
                let _ = writeln!(out, "where F: FnMut(&{ref_ty}<'_>) -> Result<(), String> {{");
                emit_otel_sync_open(out, "PageMeta", enable_otel);
                let _ = writeln!(out, "    let current_page = page.max(1);");
                let _ = writeln!(out, "    let per_page = per_page.clamp(1, 1000);");
                let _ = writeln!(out, "    let offset = (current_page - 1).saturating_mul(per_page);");
                let _ = writeln!(out, "    let conn = handle.lock_reader()?;");
                let _ = writeln!(out, "    let total_count: i64 = {{");
                let _ = writeln!(out, "        let mut cstmt = conn.prepare_cached({count_c}).map_err(|e| format!(\"prepare `{fn_name}` count: {{e}}\"))?;");
                emit_sqlite_tuple_bind_exprs(&count_exprs, "        ", out);
                let _ = writeln!(out, "        cstmt.query_row(bound, |row| row.get::<_, i64>(0)).map_err(|e| format!(\"query `{fn_name}` count: {{e}}\"))?");
                let _ = writeln!(out, "    }};");
                let _ = writeln!(out, "    let total_pages = if total_count <= 0 {{ 0 }} else {{ (total_count + per_page - 1) / per_page }};");
                let _ = writeln!(out, "    let mut stmt = conn.prepare_cached({prim_c}).map_err(|e| format!(\"prepare `{fn_name}`: {{e}}\"))?;");
                emit_sqlite_plan_hoist(p, fn_name, "    ", out);
                emit_sqlite_tuple_bind_exprs(&page_exprs, "    ", out);
                let _ = writeln!(out, "    let mut rows = stmt.query(bound).map_err(|e| format!(\"query `{fn_name}`: {{e}}\"))?;");
                let _ = writeln!(out, "    while let Some(row) = rows.next().map_err(|e| format!(\"query `{fn_name}` row: {{e}}\"))? {{");
                emit_sqlite_plan_ref_build(p, fn_name, "        ", out);
                let _ = writeln!(out, "        f(&ref_row)?;");
                let _ = writeln!(out, "    }}");
                let _ = writeln!(out, "    Ok(PageMeta {{ current_page, per_page, total_count, total_pages }})");
                emit_otel_sync_close(out, &format!("for_each_{fn_name}_ref"), enable_otel);
                let _ = writeln!(out, "}}");
                let _ = writeln!(out);
            }
            ModelQueryKind::Includes { .. } => {
                emit_sqlite_includes_fn(p, &prim_c, &params_sig, params_arg, args, enable_otel, out);
            }
            ModelQueryKind::GroupHaving { .. } => {
                let (row_name, row_fields) = p.group_row_struct.as_ref().expect("group row struct");
                let exprs = bind_exprs_from_plan(args, &p.primary_sql.sqlite_order, &[]);
                let _ = writeln!(out, "#[allow(dead_code)]");
                let _ = writeln!(out, "pub fn {fn_name}_on_conn(conn: &::rusqlite::Connection{params_sig}) -> Result<Vec<{row_name}>, String> {{");
                let _ = writeln!(out, "    let mut stmt = conn.prepare_cached({prim_c}).map_err(|e| format!(\"prepare `{fn_name}`: {{e}}\"))?;");
                emit_sqlite_tuple_bind_exprs(&exprs, "    ", out);
                let _ = writeln!(out, "    let rows = stmt.query_map(bound, |row| Ok({row_name} {{");
                for f in row_fields {
                    let _ = writeln!(out, "        {}: row.get::<_, {}>({})?,", f.name, f.rust_type(), rust_str_lit(&f.name));
                }
                let _ = writeln!(out, "    }})).map_err(|e| format!(\"query `{fn_name}`: {{e}}\"))?;");
                let _ = writeln!(out, "    let mut out = Vec::new();");
                let _ = writeln!(out, "    for item in rows {{ out.push(item.map_err(|e| format!(\"query `{fn_name}` row: {{e}}\"))?); }}");
                let _ = writeln!(out, "    Ok(out)");
                let _ = writeln!(out, "}}");
                let _ = writeln!(out);
                emit_sqlite_async_wrapper(fn_name, &params_sig, params_arg, &format!("Vec<{row_name}>"), "lock_reader", enable_otel, out);
            }
            ModelQueryKind::UpsertAll { columns, .. } => {
                let f_map: BTreeMap<&str, &RecordFieldSpec> = p.fields.iter().map(|f| (f.name.as_str(), f)).collect();
                let item_exprs: Vec<String> = columns
                    .iter()
                    .map(|c| match f_map.get(c.as_str()).map(|f| (f.ty, f.optional)) {
                        Some((ScalarType::String, false)) => format!("item.{c}.as_str()"),
                        Some((ScalarType::String, true)) => format!("item.{c}.as_deref()"),
                        _ => format!("item.{c}"),
                    })
                    .collect();
                let _ = writeln!(out, "#[allow(dead_code)]");
                let _ = writeln!(out, "pub fn {fn_name}_on_conn(conn: &::rusqlite::Connection, items: &[{}]) -> Result<u64, String> {{", p.spec.model);
                let _ = writeln!(out, "    if items.is_empty() {{ return Ok(0); }}");
                let _ = writeln!(out, "    let mut total = 0u64;");
                let _ = writeln!(out, "    let mut stmt = conn.prepare_cached({prim_c}).map_err(|e| format!(\"prepare `{fn_name}`: {{e}}\"))?;");
                let _ = writeln!(out, "    for item in items {{");
                emit_sqlite_tuple_bind_exprs(&item_exprs, "        ", out);
                let _ = writeln!(out, "        total += stmt.execute(bound).map_err(|e| format!(\"upsert `{fn_name}`: {{e}}\"))? as u64;");
                let _ = writeln!(out, "    }}");
                let _ = writeln!(out, "    Ok(total)");
                let _ = writeln!(out, "}}");
                let _ = writeln!(out);
                let _ = writeln!(out, "pub async fn {fn_name}(handle: &DbHandle, items: &[{}]) -> Result<u64, String> {{", p.spec.model);
                emit_otel_sync_open(out, "u64", enable_otel);
                let _ = writeln!(out, "    if items.is_empty() {{ return Ok(0); }}");
                let _ = writeln!(out, "    handle.with_tx(|conn| {fn_name}_on_conn(conn, items))");
                emit_otel_sync_close(out, fn_name, enable_otel);
                let _ = writeln!(out, "}}");
                let _ = writeln!(out);
            }
            _ => {
                emit_sqlite_ext_model_fn(p, &prim_c, &params_sig, params_arg, args, enable_otel, out);
            }
        }
    }
}

fn emit_sqlite_includes_fn(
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
    let _ = writeln!(out, "pub fn {fn_name}_on_conn(conn: &::rusqlite::Connection{params_sig}) -> Result<Vec<{ret_item}>, String> {{");
    let _ = writeln!(out, "    let parents: Vec<{}> = {{", p.spec.model);
    let _ = writeln!(out, "        let mut stmt = conn.prepare_cached({prim_c}).map_err(|e| format!(\"prepare `{fn_name}`: {{e}}\"))?;");
    let exprs = bind_exprs_from_plan(args, &p.primary_sql.sqlite_order, &[]);
    emit_sqlite_tuple_bind_exprs(&exprs, "        ", out);
    let _ = writeln!(out, "        let rows = stmt.query_map(bound, decode_model_{}).map_err(|e| format!(\"query `{fn_name}`: {{e}}\"))?;", to_snake(&p.spec.model));
    let _ = writeln!(out, "        let mut ps = Vec::new();");
    let _ = writeln!(out, "        for item in rows {{ ps.push(item.map_err(|e| format!(\"query `{fn_name}` row: {{e}}\"))?); }}");
    let _ = writeln!(out, "        ps");
    let _ = writeln!(out, "    }};");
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
    let _ = writeln!(out, "    for i in 0..ids.len() {{ if i > 0 {{ in_sql.push_str(\", \"); }} in_sql.push('?'); in_sql.push_str(&(i + 1).to_string()); }}");
    let _ = writeln!(out, "    in_sql.push(')');");
    let _ = writeln!(out, "    let id_params: Vec<&dyn ::rusqlite::ToSql> = ids.iter().map(|id| id as &dyn ::rusqlite::ToSql).collect();");
    let _ = writeln!(out, "    let mut cstmt = conn.prepare(&in_sql).map_err(|e| format!(\"prepare `{fn_name}` preload: {{e}}\"))?;");
    let _ = writeln!(out, "    let crows = cstmt.query_map(id_params.as_slice(), decode_model_{}).map_err(|e| format!(\"query `{fn_name}` preload: {{e}}\"))?;", to_snake(tmodel));
    match kind {
        AssocKind::HasMany => {
            let _ = writeln!(out, "    let mut grouped: std::collections::HashMap<_, Vec<{tmodel}>> = std::collections::HashMap::new();");
            let _ = writeln!(out, "    for c in crows {{ let c = c.map_err(|e| format!(\"query `{fn_name}` child: {{e}}\"))?; grouped.entry(c.{fk}).or_default().push(c); }}");
            let _ = writeln!(out, "    let mut out = Vec::with_capacity(parents.len());");
            let _ = writeln!(out, "    for p in parents {{");
            let _ = writeln!(out, "        let children = grouped.remove(&p.{}).unwrap_or_default();", p.pk_col);
            let _ = writeln!(out, "        out.push({ret_item} {{");
            for f in &p.fields { let _ = writeln!(out, "            {}: p.{},", f.name, f.name); }
            let _ = writeln!(out, "            {aname}: children,");
            let _ = writeln!(out, "        }});");
            let _ = writeln!(out, "    }}");
            let _ = writeln!(out, "    Ok(out)");
        }
        AssocKind::HasOne => {
            let _ = writeln!(out, "    let mut by_fk: std::collections::HashMap<_, {tmodel}> = std::collections::HashMap::new();");
            let _ = writeln!(out, "    for c in crows {{ let c = c.map_err(|e| format!(\"query `{fn_name}` child: {{e}}\"))?; by_fk.entry(c.{fk}).or_insert(c); }}");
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
            let _ = writeln!(out, "    for c in crows {{ let c = c.map_err(|e| format!(\"query `{fn_name}` target: {{e}}\"))?; by_id.insert(c.id, c); }}");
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
    emit_sqlite_async_wrapper(fn_name, params_sig, params_arg, &format!("Vec<{ret_item}>"), "lock_reader", enable_otel, out);
}

fn emit_sqlite_plan_hoist(p: &ModelQueryPlan, fn_name: &str, indent: &str, out: &mut String) {
    emit_sqlite_hoist_indices(&p.fields, "", "v_", fn_name, indent, out);
    if let Some((ref aname, _, _, ref tfields)) = p.eager_assoc {
        emit_sqlite_hoist_indices(tfields, &format!("{aname}__"), "a_", fn_name, indent, out);
    }
}

fn emit_sqlite_plan_ref_build(p: &ModelQueryPlan, fn_name: &str, indent: &str, out: &mut String) {
    emit_sqlite_decode_ref_fields(&p.fields, "v_", fn_name, indent, out);
    if let Some((ref aname, ref tmodel, _, ref tfields)) = p.eager_assoc {
        emit_sqlite_decode_ref_fields(tfields, "a_", fn_name, indent, out);
        let assoc_pascal = to_pascal(aname);
        let _ = writeln!(out, "{indent}let ref_row = {}With{assoc_pascal}Ref {{", p.spec.model);
        for f in &p.fields {
            let _ = writeln!(out, "{indent}    {}: v_{},", f.name, f.name);
        }
        let _ = writeln!(out, "{indent}    {aname}: {tmodel}Ref {{");
        for tf in tfields {
            let _ = writeln!(out, "{indent}        {}: a_{},", tf.name, tf.name);
        }
        if !fields_have_string(tfields) {
            let _ = writeln!(out, "{indent}        _marker: std::marker::PhantomData,");
        }
        let _ = writeln!(out, "{indent}    }},");
        let _ = writeln!(out, "{indent}}};");
    } else {
        let _ = writeln!(out, "{indent}let ref_row = ");
        emit_sqlite_ref_struct_literal(&p.spec.model, &p.fields, "v_", indent, out);
        let _ = writeln!(out, "{indent};");
    }
}
