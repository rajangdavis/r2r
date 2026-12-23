use crate::emit::{emit_otel_sync_close, emit_otel_sync_open, rust_str_lit, to_pascal, to_snake};
use crate::emit_model_encrypts::{
    emit_sqlite_decrypt_ref_locals, emit_sqlite_plan_bind, emit_upsert_pre_encrypts,
    sqlite_decode_field_expr, upsert_bind_expr,
};
use crate::emit_model_sql::{ModelParamSpec, ModelQueryPlan, SynthesizedSql};
use crate::emit_model_sqlite_ext::{emit_sqlite_ext_model_fn, emit_sqlite_read_wrapper};
use crate::emit_sqlite_cache::SqliteCachePlan;
use crate::emit_stream::{emit_sqlite_tuple_bind_exprs, fields_have_string};
use crate::ir::{RecordFieldSpec, SqlIr};
use crate::model::{model_table, table_to_record_fields, AssocKind, ModelQueryKind, ModelSpec};
use r2r_core::types::ScalarType;
use std::collections::{BTreeMap, BTreeSet};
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
        let snake = to_snake(&m.name);
        let (row_p, idx_p) = if fields.is_empty() { ("_row", "_idx") } else { ("row", "idx") };
        let _ = writeln!(out, "#[allow(dead_code)]");
        let _ = writeln!(out, "struct ModelIdx{} {{", m.name);
        for f in &fields { let _ = writeln!(out, "    {}: usize,", crate::model_ext::rust_field_ident(&f.name)); }
        let _ = writeln!(out, "}}");
        let _ = writeln!(out, "impl ModelIdx{} {{", m.name);
        let _ = writeln!(out, "    #[allow(dead_code)]");
        let _ = writeln!(out, "    fn from_stmt(_stmt: &::rusqlite::Statement<'_>) -> ::rusqlite::Result<Self> {{");
        let _ = writeln!(out, "        Ok(Self {{");
        for (i, f) in fields.iter().enumerate() { let _ = writeln!(out, "            {}: {i}usize,", crate::model_ext::rust_field_ident(&f.name)); }
        let _ = writeln!(out, "        }})");
        let _ = writeln!(out, "    }}");
        let _ = writeln!(out, "}}");
        let _ = writeln!(out, "#[allow(dead_code)]");
        let _ = writeln!(out, "fn decode_model_{snake}({row_p}: &::rusqlite::Row<'_>) -> ::rusqlite::Result<{}> {{", m.name);
        let _ = writeln!(out, "    Ok({} {{", m.name);
        for (i, f) in fields.iter().enumerate() {
            let dec = sqlite_decode_field_expr(&m.table, &m.encrypts, f, &format!("{i}usize"));
            let _ = writeln!(out, "        {}: {dec},", crate::model_ext::rust_field_ident(&f.name));
        }
        let _ = writeln!(out, "    }})");
        let _ = writeln!(out, "}}");
        let _ = writeln!(out, "#[allow(dead_code)]");
        let _ = writeln!(out, "fn decode_model_{snake}_idx({row_p}: &::rusqlite::Row<'_>, {idx_p}: &ModelIdx{}) -> ::rusqlite::Result<{}> {{", m.name, m.name);
        let _ = writeln!(out, "    Ok({} {{", m.name);
        for f in &fields {
            let fid = crate::model_ext::rust_field_ident(&f.name);
            let dec = sqlite_decode_field_expr(&m.table, &m.encrypts, f, &format!("idx.{fid}"));
            let _ = writeln!(out, "        {fid}: {dec},");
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
            let (assoc_pascal, snake) = (to_pascal(&a.name), to_snake(&m.name));
            let comp = format!("{}With{assoc_pascal}", m.name);
            let (row_p, idx_p) = if fields.is_empty() && tfields.is_empty() { ("_row", "_idx") } else { ("row", "idx") };
            let _ = writeln!(out, "#[allow(dead_code)]");
            let _ = writeln!(out, "struct ModelIdx{comp} {{");
            for f in fields { let _ = writeln!(out, "    p_{}: usize,", f.name); }
            for tf in tfields { let _ = writeln!(out, "    a_{}: usize,", tf.name); }
            let _ = writeln!(out, "}}");
            let _ = writeln!(out, "impl ModelIdx{comp} {{");
            let _ = writeln!(out, "    #[allow(dead_code)]");
            let _ = writeln!(out, "    fn from_stmt(_stmt: &::rusqlite::Statement<'_>) -> ::rusqlite::Result<Self> {{");
            let _ = writeln!(out, "        Ok(Self {{");
            for (i, f) in fields.iter().enumerate() { let _ = writeln!(out, "            p_{}: {i}usize,", f.name); }
            let base = fields.len();
            for (i, tf) in tfields.iter().enumerate() { let _ = writeln!(out, "            a_{}: {}usize,", tf.name, base + i); }
            let _ = writeln!(out, "        }})");
            let _ = writeln!(out, "    }}");
            let _ = writeln!(out, "}}");
            let _ = writeln!(out, "#[allow(dead_code)]");
            let _ = writeln!(out, "fn decode_model_{snake}_with_{}({row_p}: &::rusqlite::Row<'_>) -> ::rusqlite::Result<{comp}> {{", a.name);
            let _ = writeln!(out, "    Ok({comp} {{");
            for (i, f) in fields.iter().enumerate() {
                let dec = sqlite_decode_field_expr(&m.table, &m.encrypts, f, &format!("{i}usize"));
                let _ = writeln!(out, "        {}: {dec},", crate::model_ext::rust_field_ident(&f.name));
            }
            let _ = writeln!(out, "        {}: {} {{", a.name, tm.name);
            for (i, tf) in tfields.iter().enumerate() {
                let dec = sqlite_decode_field_expr(&tm.table, &tm.encrypts, tf, &format!("{}usize", base + i));
                let _ = writeln!(out, "            {}: {dec},", crate::model_ext::rust_field_ident(&tf.name));
            }
            let _ = writeln!(out, "        }},");
            let _ = writeln!(out, "    }})");
            let _ = writeln!(out, "}}");
            let _ = writeln!(out, "#[allow(dead_code)]");
            let _ = writeln!(out, "fn decode_model_{snake}_with_{}_idx({row_p}: &::rusqlite::Row<'_>, {idx_p}: &ModelIdx{comp}) -> ::rusqlite::Result<{comp}> {{", a.name);
            let _ = writeln!(out, "    Ok({comp} {{");
            for f in fields {
                let dec = sqlite_decode_field_expr(&m.table, &m.encrypts, f, &format!("idx.p_{}", f.name));
                let _ = writeln!(out, "        {}: {dec},", crate::model_ext::rust_field_ident(&f.name));
            }
            let _ = writeln!(out, "        {}: {} {{", a.name, tm.name);
            for tf in tfields {
                let dec = sqlite_decode_field_expr(&tm.table, &tm.encrypts, tf, &format!("idx.a_{}", tf.name));
                let _ = writeln!(out, "            {}: {dec},", crate::model_ext::rust_field_ident(&tf.name));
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
        let _ = writeln!(out, "{indent}    {}: {var_prefix}{},", crate::model_ext::rust_field_ident(&f.name), f.name);
    }
    if !fields_have_string(fields) {
        let _ = writeln!(out, "{indent}    _marker: std::marker::PhantomData,");
    }
    let _ = writeln!(out, "{indent}}}");
}


/// Emit all typed sync `*_on_conn` and async SQLite functions for synthesized `ModelQueryPlan`s.
pub(crate) fn emit_sqlite_model_fns(
    ir: &SqlIr,
    plans: &[ModelQueryPlan],
    cache_plan: &SqliteCachePlan,
    enable_otel: bool,
    out: &mut String,
) {
    let replica_models: BTreeSet<&str> = ir.models.iter().filter(|m| crate::model_has_read_replica(m)).map(|m| m.name.as_str()).collect();
    for p in plans {
        let has_replica = replica_models.contains(p.spec.model.as_str());
        let read_lock = if has_replica { "lock_for_read(current_db_role_or(DbRole::Reading))" } else { "lock_for_read(current_db_role())" };
        let fn_name = &p.spec.fn_name;
        let prim_c = format!("{}_SQLITE", p.primary_sql.const_name);
        let args: &[ModelParamSpec] = p.params_struct.as_ref().map(|(_, a)| a.as_slice()).unwrap_or(&[]);
        let params_sig = p.params_struct.as_ref().map(|(n, _)| format!(", params: &{n}")).unwrap_or_default();
        let params_arg = if p.params_struct.is_some() { ", params" } else { "" };
        let (row_ty, ref_ty, dec_fn, idx_ty, dec_idx_fn) = match &p.eager_assoc {
            Some((aname, _, _, _)) => (
                format!("{}With{}", p.spec.model, to_pascal(aname)),
                format!("{}With{}Ref", p.spec.model, to_pascal(aname)),
                format!("decode_model_{}_with_{aname}", to_snake(&p.spec.model)),
                format!("ModelIdx{}With{}", p.spec.model, to_pascal(aname)),
                format!("decode_model_{}_with_{aname}_idx", to_snake(&p.spec.model)),
            ),
            None => (
                p.spec.model.clone(),
                format!("{}Ref", p.spec.model),
                format!("decode_model_{}", to_snake(&p.spec.model)),
                format!("ModelIdx{}", p.spec.model),
                format!("decode_model_{}_idx", to_snake(&p.spec.model)),
            ),
        };

        match &p.spec.kind {
            ModelQueryKind::Count { .. } => {
                let _ = writeln!(out, "#[allow(dead_code)]");
                let _ = writeln!(out, "pub fn {fn_name}_on_conn(conn: &::rusqlite::Connection{params_sig}) -> Result<i64, String> {{");
                let _ = writeln!(out, "    let mut stmt = conn.prepare_cached({prim_c}).map_err(|e| format!(\"prepare `{fn_name}`: {{e}}\"))?;");
                emit_sqlite_plan_bind(args, &p.primary_sql.sqlite_order, &[], "    ", out);
                let _ = writeln!(out, "    stmt.query_row(bound, |row| row.get::<_, i64>(0)).map_err(|e| format!(\"query `{fn_name}`: {{e}}\"))");
                let _ = writeln!(out, "}}");
                let _ = writeln!(out);
                emit_sqlite_read_wrapper(fn_name, &params_sig, params_arg, "i64", has_replica, enable_otel, out);
            }
            ModelQueryKind::Find { .. } => {
                let _ = writeln!(out, "#[allow(dead_code)]");
                let _ = writeln!(out, "pub fn {fn_name}_on_conn(conn: &::rusqlite::Connection{params_sig}) -> Result<Option<{row_ty}>, String> {{");
                let _ = writeln!(out, "    let mut stmt = conn.prepare_cached({prim_c}).map_err(|e| format!(\"prepare `{fn_name}`: {{e}}\"))?;");
                emit_sqlite_plan_bind(args, &p.primary_sql.sqlite_order, &[], "    ", out);
                let _ = writeln!(out, "    match stmt.query_row(bound, {dec_fn}) {{");
                let _ = writeln!(out, "        Ok(v) => Ok(Some(v)),");
                let _ = writeln!(out, "        Err(::rusqlite::Error::QueryReturnedNoRows) => Ok(None),");
                let _ = writeln!(out, "        Err(e) => Err(format!(\"query `{fn_name}`: {{e}}\")),");
                let _ = writeln!(out, "    }}");
                let _ = writeln!(out, "}}");
                let _ = writeln!(out);
                emit_sqlite_read_wrapper(fn_name, &params_sig, params_arg, &format!("Option<{row_ty}>"), has_replica, enable_otel, out);

                let _ = writeln!(out, "pub async fn with_{fn_name}_ref<R, F>(handle: &DbHandle{params_sig}, f: F) -> Result<Option<R>, String>");
                let _ = writeln!(out, "where F: FnOnce(&{ref_ty}<'_>) -> Result<R, String> {{");
                emit_otel_sync_open(out, "Option<R>", enable_otel);
                let _ = writeln!(out, "    let conn = handle.{read_lock}?;");
                let _ = writeln!(out, "    let mut stmt = conn.prepare_cached({prim_c}).map_err(|e| format!(\"prepare `{fn_name}`: {{e}}\"))?;");
                emit_sqlite_plan_hoist(p, fn_name, "    ", out);
                emit_sqlite_plan_bind(args, &p.primary_sql.sqlite_order, &[], "    ", out);
                let _ = writeln!(out, "    let mut rows = stmt.query(bound).map_err(|e| format!(\"query `{fn_name}`: {{e}}\"))?;");
                let _ = writeln!(out, "    let Some(row) = rows.next().map_err(|e| format!(\"query `{fn_name}` row: {{e}}\"))? else {{ return Ok(None); }};");
                emit_sqlite_plan_ref_build(p, fn_name, "    ", out);
                let _ = writeln!(out, "    f(&ref_row).map(Some)");
                emit_otel_sync_close(out, &format!("with_{fn_name}_ref"), enable_otel);
                let _ = writeln!(out, "}}");
                let _ = writeln!(out);
            }
            ModelQueryKind::List { reverse_rows, has_limit, .. } => {
                let _ = writeln!(out, "#[allow(dead_code)]");
                let _ = writeln!(out, "pub fn {fn_name}_on_conn(conn: &::rusqlite::Connection{params_sig}) -> Result<Vec<{row_ty}>, String> {{");
                let _ = writeln!(out, "    let mut stmt = conn.prepare_cached({prim_c}).map_err(|e| format!(\"prepare `{fn_name}`: {{e}}\"))?;");
                let _ = writeln!(out, "    let __idx = {idx_ty}::from_stmt(&stmt).map_err(|e| format!(\"query `{fn_name}` cols: {{e}}\"))?;");
                emit_sqlite_plan_bind(args, &p.primary_sql.sqlite_order, &[], "    ", out);
                let _ = writeln!(out, "    let rows = stmt.query_map(bound, |r| {dec_idx_fn}(r, &__idx)).map_err(|e| format!(\"query `{fn_name}`: {{e}}\"))?;");
                if *has_limit && args.iter().any(|a| a.name == "limit" && matches!(a.ty, ScalarType::I64 | ScalarType::I32)) {
                    let _ = writeln!(out, "    let mut out = Vec::with_capacity((params.limit.max(0) as usize).min(1024));");
                } else {
                    let _ = writeln!(out, "    let mut out = Vec::new();");
                }
                let _ = writeln!(out, "    for item in rows {{ out.push(item.map_err(|e| format!(\"query `{fn_name}` row: {{e}}\"))?); }}");
                if *reverse_rows {
                    let _ = writeln!(out, "    out.reverse();");
                }
                let _ = writeln!(out, "    Ok(out)");
                let _ = writeln!(out, "}}");
                let _ = writeln!(out);
                emit_sqlite_read_wrapper(fn_name, &params_sig, params_arg, &format!("Vec<{row_ty}>"), has_replica, enable_otel, out);

                let _ = writeln!(out, "pub async fn for_each_{fn_name}_ref<F>(handle: &DbHandle{params_sig}, mut f: F) -> Result<(), String>");
                let _ = writeln!(out, "where F: FnMut(&{ref_ty}<'_>) -> Result<(), String> {{");
                emit_otel_sync_open(out, "()", enable_otel);
                let _ = writeln!(out, "    let conn = handle.{read_lock}?;");
                let _ = writeln!(out, "    let mut stmt = conn.prepare_cached({prim_c}).map_err(|e| format!(\"prepare `{fn_name}`: {{e}}\"))?;");
                emit_sqlite_plan_hoist(p, fn_name, "    ", out);
                emit_sqlite_plan_bind(args, &p.primary_sql.sqlite_order, &[], "    ", out);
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

                let _ = writeln!(out, "#[allow(dead_code)]");
                let _ = writeln!(out, "pub fn {fn_name}_on_conn(conn: &::rusqlite::Connection{params_sig}, page: i64, per_page: i64) -> Result<Page<{row_ty}>, String> {{");
                let _ = writeln!(out, "    let current_page = page.max(1);");
                let _ = writeln!(out, "    let per_page = per_page.clamp(1, 1000);");
                let _ = writeln!(out, "    let offset = (current_page - 1).saturating_mul(per_page);");
                let _ = writeln!(out, "    let total_count: i64 = {{");
                let _ = writeln!(out, "        let mut cstmt = conn.prepare_cached({count_c}).map_err(|e| format!(\"prepare `{fn_name}` count: {{e}}\"))?;");
                emit_sqlite_plan_bind(args, &sec.sqlite_order, &[], "        ", out);
                let _ = writeln!(out, "        cstmt.query_row(bound, |row| row.get::<_, i64>(0)).map_err(|e| format!(\"query `{fn_name}` count: {{e}}\"))?");
                let _ = writeln!(out, "    }};");
                let _ = writeln!(out, "    let total_pages = if total_count <= 0 {{ 0 }} else {{ (total_count + per_page - 1) / per_page }};");
                let _ = writeln!(out, "    let mut stmt = conn.prepare_cached({prim_c}).map_err(|e| format!(\"prepare `{fn_name}`: {{e}}\"))?;");
                let _ = writeln!(out, "    let __idx = {idx_ty}::from_stmt(&stmt).map_err(|e| format!(\"query `{fn_name}` cols: {{e}}\"))?;");
                emit_sqlite_plan_bind(args, &p.primary_sql.sqlite_order, &[("limit", "per_page"), ("offset", "offset")], "    ", out);
                let _ = writeln!(out, "    let rows = stmt.query_map(bound, |r| {dec_idx_fn}(r, &__idx)).map_err(|e| format!(\"query `{fn_name}`: {{e}}\"))?;");
                let _ = writeln!(out, "    let mut items = Vec::with_capacity((per_page as usize).min(1024));");
                let _ = writeln!(out, "    for item in rows {{ items.push(item.map_err(|e| format!(\"query `{fn_name}` row: {{e}}\"))?); }}");
                let _ = writeln!(out, "    Ok(Page {{ items, meta: PageMeta {{ current_page, per_page, total_count, total_pages }} }})");
                let _ = writeln!(out, "}}");
                let _ = writeln!(out);

                let _ = writeln!(out, "pub async fn {fn_name}(handle: &DbHandle{params_sig}, page: i64, per_page: i64) -> Result<Page<{row_ty}>, String> {{");
                emit_otel_sync_open(out, &format!("Page<{row_ty}>"), enable_otel);
                let _ = writeln!(out, "    let conn = handle.{read_lock}?;");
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
                let _ = writeln!(out, "    let conn = handle.{read_lock}?;");
                let _ = writeln!(out, "    let total_count: i64 = {{");
                let _ = writeln!(out, "        let mut cstmt = conn.prepare_cached({count_c}).map_err(|e| format!(\"prepare `{fn_name}` count: {{e}}\"))?;");
                emit_sqlite_plan_bind(args, &sec.sqlite_order, &[], "        ", out);
                let _ = writeln!(out, "        cstmt.query_row(bound, |row| row.get::<_, i64>(0)).map_err(|e| format!(\"query `{fn_name}` count: {{e}}\"))?");
                let _ = writeln!(out, "    }};");
                let _ = writeln!(out, "    let total_pages = if total_count <= 0 {{ 0 }} else {{ (total_count + per_page - 1) / per_page }};");
                let _ = writeln!(out, "    let mut stmt = conn.prepare_cached({prim_c}).map_err(|e| format!(\"prepare `{fn_name}`: {{e}}\"))?;");
                emit_sqlite_plan_hoist(p, fn_name, "    ", out);
                emit_sqlite_plan_bind(args, &p.primary_sql.sqlite_order, &[("limit", "per_page"), ("offset", "offset")], "    ", out);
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
                crate::emit_model_includes::emit_sqlite_includes_fn(p, &prim_c, &params_sig, params_arg, args, has_replica, enable_otel, out);
            }
            ModelQueryKind::Preload { .. } => {
                crate::emit_model_includes::emit_sqlite_preload_fn(p, &prim_c, &params_sig, params_arg, args, has_replica, enable_otel, out);
            }
            ModelQueryKind::FindBatch { .. } => {
                crate::emit_model_r2::emit_sqlite_find_batch_fn(p, &prim_c, &params_sig, params_arg, args, has_replica, enable_otel, out);
            }
            ModelQueryKind::GroupHaving { group_by, has_limit, .. } => {
                let (row_name, row_fields) = p.group_row_struct.as_ref().expect("group row struct");
                let static_ord = row_fields.len() == group_by.len() + 1;
                let _ = writeln!(out, "#[allow(dead_code)]");
                let _ = writeln!(out, "pub fn {fn_name}_on_conn(conn: &::rusqlite::Connection{params_sig}) -> Result<Vec<{row_name}>, String> {{");
                let _ = writeln!(out, "    let mut stmt = conn.prepare_cached({prim_c}).map_err(|e| format!(\"prepare `{fn_name}`: {{e}}\"))?;");
                if !static_ord {
                    for f in row_fields {
                    let _ = writeln!(out, "    let __idx_{} = stmt.column_index({}).map_err(|e| format!(\"query `{fn_name}` col `{}`: {{e}}\"))?;", f.name, rust_str_lit(&f.name), f.name);
                    }
                }
                emit_sqlite_plan_bind(args, &p.primary_sql.sqlite_order, &[], "    ", out);
                let _ = writeln!(out, "    let rows = stmt.query_map(bound, |row| Ok({row_name} {{");
                for (i, f) in row_fields.iter().enumerate() {
                    let col_arg = if static_ord { format!("{i}usize") } else { format!("__idx_{}", f.name) };
                    let dec = sqlite_decode_field_expr(&p.model_table, &p.model_encrypts, f, &col_arg);
                    let _ = writeln!(out, "        {}: {dec},", crate::model_ext::rust_field_ident(&f.name));
                }
                let _ = writeln!(out, "    }})).map_err(|e| format!(\"query `{fn_name}`: {{e}}\"))?;");
                if *has_limit && args.iter().any(|a| a.name == "limit" && matches!(a.ty, ScalarType::I64 | ScalarType::I32)) {
                    let _ = writeln!(out, "    let mut out = Vec::with_capacity((params.limit.max(0) as usize).min(1024));");
                } else {
                    let _ = writeln!(out, "    let mut out = Vec::new();");
                }
                let _ = writeln!(out, "    for item in rows {{ out.push(item.map_err(|e| format!(\"query `{fn_name}` row: {{e}}\"))?); }}");
                let _ = writeln!(out, "    Ok(out)");
                let _ = writeln!(out, "}}");
                let _ = writeln!(out);
                emit_sqlite_read_wrapper(fn_name, &params_sig, params_arg, &format!("Vec<{row_name}>"), has_replica, enable_otel, out);
            }
            ModelQueryKind::UpsertAll { columns, .. } => {
                let f_map: BTreeMap<&str, &RecordFieldSpec> = p.fields.iter().map(|f| (f.name.as_str(), f)).collect();
                let item_exprs: Vec<String> = columns.iter().map(|c| upsert_bind_expr(p, c, &f_map)).collect();
                let _ = writeln!(out, "#[allow(dead_code)]");
                let wmask = cache_plan.model_write_masks.get(fn_name).copied().unwrap_or(u64::MAX);
                let _ = writeln!(out, "pub fn {fn_name}_on_conn(conn: &::rusqlite::Connection, items: &[{}]) -> Result<u64, String> {{", p.spec.model);
                let _ = writeln!(out, "    if items.is_empty() {{ return Ok(0); }}");
                let _ = writeln!(out, "    db_note_table_write({wmask:#x}u64);");
                let _ = writeln!(out, "    let mut total = 0u64;");
                let _ = writeln!(out, "    let mut stmt = conn.prepare_cached({prim_c}).map_err(|e| format!(\"prepare `{fn_name}`: {{e}}\"))?;");
                let _ = writeln!(out, "    for item in items {{");
                emit_upsert_pre_encrypts(p, columns, "        ", out);
                emit_sqlite_tuple_bind_exprs(&item_exprs, "        ", out);
                let _ = writeln!(out, "        total += stmt.execute(bound).map_err(|e| format!(\"upsert `{fn_name}`: {{e}}\"))? as u64;");
                let _ = writeln!(out, "    }}");
                let _ = writeln!(out, "    Ok(total)");
                let _ = writeln!(out, "}}");
                let _ = writeln!(out);
                let _ = writeln!(out, "pub async fn {fn_name}(handle: &DbHandle, items: &[{}]) -> Result<u64, String> {{", p.spec.model);
                let _ = writeln!(out, "    guard_write_role(current_db_role())?;");
                let _ = writeln!(out, "    if items.is_empty() {{ return Ok(0); }}");
                let _ = writeln!(out, "    let _gate = handle.writer_gate.acquire().await;");
                emit_otel_sync_open(out, "u64", enable_otel);
                let _ = writeln!(out, "    handle.with_tx(|conn| {fn_name}_on_conn(conn, items))");
                emit_otel_sync_close(out, fn_name, enable_otel);
                let _ = writeln!(out, "}}");
                let _ = writeln!(out);
            }
            _ => {
                emit_sqlite_ext_model_fn(p, &prim_c, &params_sig, params_arg, args, cache_plan, has_replica, enable_otel, out);
            }
        }
    }
}

fn emit_sqlite_plan_hoist(p: &ModelQueryPlan, _fn_name: &str, indent: &str, out: &mut String) {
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

fn emit_sqlite_plan_ref_build(p: &ModelQueryPlan, fn_name: &str, indent: &str, out: &mut String) {
    emit_sqlite_decode_ref_fields(&p.fields, "v_", fn_name, indent, out);
    emit_sqlite_decrypt_ref_locals(&p.model_table, &p.model_encrypts, &p.fields, "v_", fn_name, indent, out);
    if let Some((ref aname, ref tmodel, ref ttable, ref tfields)) = p.eager_assoc {
        emit_sqlite_decode_ref_fields(tfields, "a_", fn_name, indent, out);
        emit_sqlite_decrypt_ref_locals(ttable, &p.eager_encrypts, tfields, "a_", fn_name, indent, out);
        let assoc_pascal = to_pascal(aname);
        let _ = writeln!(out, "{indent}let ref_row = {}With{assoc_pascal}Ref {{", p.spec.model);
        for f in &p.fields {
            let _ = writeln!(out, "{indent}    {}: v_{},", crate::model_ext::rust_field_ident(&f.name), f.name);
        }
        let _ = writeln!(out, "{indent}    {aname}: {tmodel}Ref {{");
        for tf in tfields {
            let _ = writeln!(out, "{indent}        {}: a_{},", crate::model_ext::rust_field_ident(&tf.name), tf.name);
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
