//! Wave R2a SQL codegen: stale-object mapping, counter caches, keyset `FindBatch`,
//! and transactional `accepts_nested_attributes_for` writers across SQLite, MySQL, and PostgreSQL.

use crate::emit::{rust_str_lit, to_pascal, to_snake};
use crate::emit_model_mysql::{emit_mysql_decode_rows, emit_mysql_plan_bind};
use crate::emit_model_mysql_ext::{emit_mysql_on_tx_header, emit_mysql_pool_wrapper, emit_mysql_read_pool_wrapper};
use crate::emit_model_pg_ext::{emit_pg_on_tx_header, emit_pg_pool_wrapper, emit_pg_read_pool_wrapper};
use crate::emit_model_postgres::emit_pg_plan_bind;
use crate::emit_model_sql::{append_where_dialect, dedup_filter_args, make_synth_dialects, ModelParamSpec, ModelQueryPlan};
use crate::emit_model_encrypts::{attach_filter_encrypts, emit_sqlite_plan_bind};
use crate::emit_model_sqlite_ext::{emit_sqlite_async_wrapper, emit_sqlite_read_wrapper};
use crate::emit_sqlite_cache::SqliteCachePlan;
use crate::ir::{RecordFieldSpec, SqlIr};
use crate::model::{model_primary_key, model_table, schema_col_to_scalar, table_to_record_fields, AssocKind, ModelQuerySpec, ModelSpec, WhereFilter};
use crate::model_ext::rust_field_ident;
use crate::schema::TableColumnSpec;
use r2r_core::types::ScalarType;
use r2r_record::counter_cache_column;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

#[derive(Clone, Copy)]
pub(crate) enum R2Adapter { Sqlite, Mysql, Pg }

/// Resolved counter-cache target for one `belongs_to ..., counter_cache:` association.
#[derive(Debug, Clone)]
pub(crate) struct CounterCacheTarget {
    pub fk_col: String,
    pub fk_optional: bool,
    pub fk_ty: ScalarType,
    pub parent_model: String,
    pub parent_table: String,
    pub parent_pk: String,
    pub parent_pk_ty: ScalarType,
    pub parent_pk_nullable: bool,
    pub parent_pk_cast: &'static str,
    pub counter_col: String,
    pub assoc_slug: String,
}

pub(crate) fn col_method_slug(col: &str) -> String {
    col.chars().map(|ch| if ch.is_ascii_alphanumeric() || ch == '_' { ch } else { '_' }).collect()
}

/// Emit `pub fn map_persist_err_for` once when `ir.models` is non-empty.
pub fn emit_map_persist_err_helper(ir: &SqlIr, out: &mut String) {
    if ir.models.is_empty() { return; }
    let _ = writeln!(out, "#[allow(dead_code)]");
    let _ = writeln!(out, "pub fn map_persist_err_for(model: &'static str, msg: String) -> LifecycleError {{");
    let _ = writeln!(out, "    if let Some(rest) = msg.strip_prefix(\"__r2r_stale_object:\") {{");
    let _ = writeln!(out, "        let mut parts = rest.splitn(2, ':');");
    let _ = writeln!(out, "        let id = parts.next().and_then(|s| s.parse::<i64>().ok()).unwrap_or(0);");
    let _ = writeln!(out, "        let expected_version = parts.next().and_then(|s| s.parse::<i64>().ok()).unwrap_or(0);");
    let _ = writeln!(out, "        return LifecycleError::StaleObject {{ model, id, expected_version }};");
    let _ = writeln!(out, "    }}");
    let _ = writeln!(out, "    LifecycleError::Failed(msg)");
    let _ = writeln!(out, "}}\n");
}

/// Resolve all `counter_cache` targets declared on `m`'s `belongs_to` associations.
pub(crate) fn resolve_counter_caches(m: &ModelSpec, ir: &SqlIr) -> Vec<CounterCacheTarget> {
    let Some(ct) = model_table(m, ir.schema.as_ref()) else { return Vec::new(); };
    let cfields = table_to_record_fields(ct);
    let mut out = Vec::new();
    for a in &m.associations {
        if a.kind != AssocKind::BelongsTo { continue; }
        let Some(counter_col) = counter_cache_column(m, a) else { continue; };
        let Some(pm) = ir.models.iter().find(|p| p.name == a.target_model) else { continue; };
        let Some(pt) = model_table(pm, ir.schema.as_ref()) else { continue; };
        let (parent_pk, parent_pk_ty) = model_primary_key(pt);
        let Some(pk_col) = pt.columns.iter().find(|c| c.name == parent_pk) else { continue; };
        let Some(fk_f) = cfields.iter().find(|f| f.name == a.foreign_key) else { continue; };
        let assoc_slug = pm.associations.iter()
            .find(|pa| pa.kind == AssocKind::HasMany && pa.target_model == m.name && pa.foreign_key == a.foreign_key)
            .map(|pa| col_method_slug(&pa.name))
            .unwrap_or_else(|| col_method_slug(&m.table));
        out.push(CounterCacheTarget {
            fk_col: a.foreign_key.clone(), fk_optional: fk_f.optional, fk_ty: fk_f.ty,
            parent_model: pm.rust_name(), parent_table: pt.name.clone(), parent_pk: parent_pk.to_string(),
            parent_pk_ty, parent_pk_nullable: pk_col.nullable,
            parent_pk_cast: pk_col.col_type.pg_bind_cast(pk_col.array_of),
            counter_col, assoc_slug,
        });
    }
    out
}

fn cc_update_sql(adapter: R2Adapter, cc: &CounterCacheTarget, inc: bool) -> String {
    let expr = if inc {
        format!("COALESCE({}, 0) + 1", cc.counter_col)
    } else {
        format!("CASE WHEN COALESCE({}, 0) > 0 THEN {} - 1 ELSE 0 END", cc.counter_col, cc.counter_col)
    };
    let ph = match adapter { R2Adapter::Sqlite => "?1".to_string(), R2Adapter::Mysql => "?".to_string(), R2Adapter::Pg => format!("$1{}", cc.parent_pk_cast) };
    format!("UPDATE {} SET {} = {expr} WHERE {} = {ph}", cc.parent_table, cc.counter_col, cc.parent_pk)
}

fn emit_cc_exec(adapter: R2Adapter, cc: &CounterCacheTarget, inc: bool, val_ref: &str, cache_plan: Option<&SqliteCachePlan>, ind: &str, out: &mut String) {
    let sql = rust_str_lit(&cc_update_sql(adapter, cc, inc));
    let op = if inc { "inc" } else { "dec" };
    let tbl = &cc.parent_table;
    match adapter {
        R2Adapter::Sqlite => {
            let wmask = cache_plan.map(|cp| cp.table_bit(tbl)).unwrap_or(u64::MAX);
            let _ = writeln!(out, "{ind}db_note_table_write({wmask:#x}u64);");
            let _ = writeln!(out, "{ind}conn.execute({sql}, ({val_ref},)).map_err(|e| format!(\"counter_cache {op} `{tbl}`: {{e}}\"))?;");
        }
        R2Adapter::Mysql | R2Adapter::Pg => {
            let bind = if cc.fk_ty == ScalarType::String { format!("{val_ref}.as_str()") } else { format!("*{val_ref}") };
            let _ = writeln!(out, "{ind}let _ = ::sqlx::query({sql}).bind({bind}).execute(&mut *conn).await.map_err(|e| format!(\"counter_cache {op} `{tbl}`: {{e}}\"))?;");
        }
    }
}

/// Emit counter-cache increments after inserting a child row.
pub(crate) fn emit_cc_after_insert(adapter: R2Adapter, ccs: &[CounterCacheTarget], cache_plan: Option<&SqliteCachePlan>, ind: &str, out: &mut String) {
    for cc in ccs {
        let rf = rust_field_ident(&cc.fk_col);
        if cc.fk_optional {
            let _ = writeln!(out, "{ind}if let Some(ref __cc_id) = rec.{rf} {{");
            emit_cc_exec(adapter, cc, true, "__cc_id", cache_plan, &format!("{ind}    "), out);
            let _ = writeln!(out, "{ind}}}");
        } else {
            emit_cc_exec(adapter, cc, true, &format!("&rec.{rf}"), cache_plan, ind, out);
        }
    }
}

/// Emit counter-cache decrements/increments when a dirty FK changed on update.
pub(crate) fn emit_cc_after_update(adapter: R2Adapter, ccs: &[CounterCacheTarget], cache_plan: Option<&SqliteCachePlan>, ind: &str, out: &mut String) {
    for cc in ccs {
        let slug = col_method_slug(&cc.fk_col);
        let _ = writeln!(out, "{ind}if let Some((__old_fk, __new_fk)) = tracked.{slug}_change() {{");
        let _ = writeln!(out, "{ind}    if __old_fk != __new_fk {{");
        if cc.fk_optional {
            let _ = writeln!(out, "{ind}        if let Some(ref __id) = *__old_fk {{");
            emit_cc_exec(adapter, cc, false, "__id", cache_plan, &format!("{ind}            "), out);
            let _ = writeln!(out, "{ind}        }}");
            let _ = writeln!(out, "{ind}        if let Some(ref __id) = *__new_fk {{");
            emit_cc_exec(adapter, cc, true, "__id", cache_plan, &format!("{ind}            "), out);
            let _ = writeln!(out, "{ind}        }}");
        } else {
            emit_cc_exec(adapter, cc, false, "__old_fk", cache_plan, &format!("{ind}        "), out);
            emit_cc_exec(adapter, cc, true, "__new_fk", cache_plan, &format!("{ind}        "), out);
        }
        let _ = writeln!(out, "{ind}    }}");
        let _ = writeln!(out, "{ind}}}");
    }
}

/// Emit pre-DELETE FK fetch for models with counter caches.
pub(crate) fn emit_cc_before_destroy(adapter: R2Adapter, tbl: &str, pk: &str, pk_cast: &str, ccs: &[CounterCacheTarget], ind: &str, out: &mut String) {
    for (i, cc) in ccs.iter().enumerate() {
        let fk = &cc.fk_col;
        let rty = if cc.fk_optional { format!("Option<{}>", cc.fk_ty.as_rust()) } else { cc.fk_ty.as_rust().to_string() };
        match adapter {
            R2Adapter::Sqlite => {
                let sql = rust_str_lit(&format!("SELECT {fk} FROM {tbl} WHERE {pk} = ?1"));
                let _ = writeln!(out, "{ind}let __cc_old_{i}: Option<{rty}> = match conn.query_row({sql}, (pk,), |r| r.get::<_, {rty}>(0)) {{\n{ind}    Ok(v) => Some(v),\n{ind}    Err(::rusqlite::Error::QueryReturnedNoRows) => None,\n{ind}    Err(e) => return Err(format!(\"counter_cache fetch `{tbl}`: {{e}}\")),\n{ind}}};");
            }
            R2Adapter::Mysql | R2Adapter::Pg => {
                let ph = if matches!(adapter, R2Adapter::Pg) { format!("$1{pk_cast}") } else { "?".to_string() };
                let sql = rust_str_lit(&format!("SELECT {fk} FROM {tbl} WHERE {pk} = {ph}"));
                let _ = writeln!(out, "{ind}let __cc_old_{i}: Option<{rty}> = match ::sqlx::query({sql}).bind(pk).fetch_optional(&mut *conn).await.map_err(|e| format!(\"counter_cache fetch `{tbl}`: {{e}}\"))? {{\n{ind}    Some(ref row) => Some(::sqlx::Row::try_get::<{rty}, _>(row, 0usize).map_err(|e| format!(\"counter_cache decode `{tbl}`: {{e}}\"))?),\n{ind}    None => None,\n{ind}}};");
            }
        }
    }
}

/// Emit post-DELETE counter-cache decrements when rows were actually deleted.
pub(crate) fn emit_cc_after_destroy(adapter: R2Adapter, ccs: &[CounterCacheTarget], cache_plan: Option<&SqliteCachePlan>, ind: &str, out: &mut String) {
    for (i, cc) in ccs.iter().enumerate() {
        if cc.fk_optional {
            let _ = writeln!(out, "{ind}if let Some(Some(ref __cc_id)) = __cc_old_{i} {{");
            emit_cc_exec(adapter, cc, false, "__cc_id", cache_plan, &format!("{ind}    "), out);
            let _ = writeln!(out, "{ind}}}");
        } else {
            let _ = writeln!(out, "{ind}if let Some(ref __cc_id) = __cc_old_{i} {{");
            emit_cc_exec(adapter, cc, false, "__cc_id", cache_plan, &format!("{ind}    "), out);
            let _ = writeln!(out, "{ind}}}");
        }
    }
}

fn pk_param_str(ty: ScalarType, nullable: bool) -> String {
    if ty == ScalarType::String && !nullable { "&str".to_string() }
    else if nullable { format!("Option<{}>", ty.as_rust()) }
    else { ty.as_rust().to_string() }
}

/// Emit `reset_counters_<parent_slug>_<assoc_slug>` functions for the requested adapter.
pub(crate) fn emit_reset_counters(adapter: R2Adapter, ir: &SqlIr, cache_plan: Option<&SqliteCachePlan>, enable_otel: bool, out: &mut String) {
    let mut seen: BTreeSet<(String, String)> = BTreeSet::new();
    for m in &ir.models {
        let Some(ct) = model_table(m, ir.schema.as_ref()) else { continue; };
        for cc in resolve_counter_caches(m, ir) {
            let pslug = to_snake(&cc.parent_model);
            if !seen.insert((pslug.clone(), cc.assoc_slug.clone())) { continue; }
            let fname = format!("reset_counters_{pslug}_{}", cc.assoc_slug);
            let pparam = pk_param_str(cc.parent_pk_ty, cc.parent_pk_nullable);
            let ph = match adapter { R2Adapter::Sqlite => "?1".to_string(), R2Adapter::Mysql => "?".to_string(), R2Adapter::Pg => format!("$1{}", cc.parent_pk_cast) };
            let sql = rust_str_lit(&format!("UPDATE {} SET {} = (SELECT COUNT(*) FROM {} WHERE {}.{} = {}.{}) WHERE {} = {ph}", cc.parent_table, cc.counter_col, ct.name, ct.name, cc.fk_col, cc.parent_table, cc.parent_pk, cc.parent_pk));
            match adapter {
                R2Adapter::Sqlite => {
                    let wmask = cache_plan.map(|cp| cp.table_bit(&cc.parent_table)).unwrap_or(u64::MAX);
                    let _ = writeln!(out, "#[allow(dead_code)]\npub fn {fname}_on_conn(conn: &::rusqlite::Connection, parent_id: {pparam}) -> Result<u64, String> {{\n    db_note_table_write({wmask:#x}u64);\n    let n = conn.execute({sql}, (parent_id,)).map_err(|e| format!(\"{fname}: {{e}}\"))?;\n    Ok(n as u64)\n}}\n");
                    emit_sqlite_async_wrapper(&fname, &format!(", parent_id: {pparam}"), ", parent_id", "u64", "lock_writer", enable_otel, out);
                }
                R2Adapter::Mysql => {
                    emit_mysql_on_tx_header(&fname, &format!(", parent_id: {pparam}"), "u64", out);
                    let _ = writeln!(out, "    let done = ::sqlx::query({sql}).bind(parent_id).execute(exec).await.map_err(|e| format!(\"{fname}: {{e}}\"))?;\n    Ok(done.rows_affected())\n}}\n");
                    emit_mysql_pool_wrapper(&fname, &format!(", parent_id: {pparam}"), ", parent_id", "u64", enable_otel, out);
                }
                R2Adapter::Pg => {
                    emit_pg_on_tx_header(&fname, &format!(", parent_id: {pparam}"), "u64", out);
                    let _ = writeln!(out, "    let done = ::sqlx::query({sql}).bind(parent_id).execute(exec).await.map_err(|e| format!(\"{fname}: {{e}}\"))?;\n    Ok(done.rows_affected())\n}}\n");
                    emit_pg_pool_wrapper(&fname, &format!(", parent_id: {pparam}"), ", parent_id", "u64", enable_otel, out);
                }
            }
        }
    }
}

/// Synthesize a `ModelQueryPlan` for `ModelQueryKind::FindBatch`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn synthesize_find_batch_plan(
    mq: &ModelQuerySpec, model: &ModelSpec, pk_col: &str, pk_ty: ScalarType,
    fields: Vec<RecordFieldSpec>, upper: &str, params_name: &str,
    filters: &[WhereFilter], has_finish: bool,
) -> ModelQueryPlan {
    let cols: Vec<String> = fields.iter().map(|f| f.name.clone()).collect();
    let cols_str = cols.join(", ");
    let empty_alias = BTreeMap::new();
    let primary_sql = make_synth_dialects(&format!("SQL_{upper}"), &mq.fn_name, false, |d| {
        let mut sql = format!("SELECT {cols_str} FROM {}", model.table);
        if filters.is_empty() {
            let _ = write!(sql, " WHERE {pk_col} > :after_id");
        } else {
            append_where_dialect(&mut sql, None, filters, &empty_alias, d);
            let _ = write!(sql, " AND {pk_col} > :after_id");
        }
        if has_finish { let _ = write!(sql, " AND {pk_col} <= :finish"); }
        let _ = write!(sql, " ORDER BY {pk_col} ASC LIMIT :batch_size");
        sql
    }, format!("Vec<{}>", model.name), cols);
    let mut args = dedup_filter_args(filters, false, false, None);
    attach_filter_encrypts(model, filters, &mut args);
    args.push(ModelParamSpec { name: "after_id".to_string(), ty: pk_ty, optional: false, encrypt: None });
    if has_finish { args.push(ModelParamSpec { name: "finish".to_string(), ty: pk_ty, optional: false, encrypt: None }); }
    args.push(ModelParamSpec { name: "batch_size".to_string(), ty: ScalarType::I64, optional: false, encrypt: None });
    ModelQueryPlan {
        spec: mq.clone(), model_table: model.table.clone(), model_encrypts: model.encrypts.clone(), model_digests: model.digests.clone(), eager_encrypts: Vec::new(), pk_col: pk_col.to_string(), fields, eager_assoc: None, includes_assoc: None,
        preload_nodes: Vec::new(), group_row_struct: None, params_struct: Some((params_name.to_string(), args)),
        primary_sql, secondary_sql: None, extra_sqls: Vec::new(), destroy_steps: Vec::new(), scalar_field: None, aggregate_ty: None,
    }
}

/// Emit SQLite `FindBatch` functions (`<fn>_on_conn` and async `<fn>`).
pub(crate) fn emit_sqlite_find_batch_fn(p: &ModelQueryPlan, prim_c: &str, params_sig: &str, params_arg: &str, args: &[ModelParamSpec], has_read_replica: bool, enable_otel: bool, out: &mut String) {
    let (fn_name, model, snake) = (&p.spec.fn_name, &p.spec.model, to_snake(&p.spec.model));
    let _ = writeln!(out, "#[allow(dead_code)]\npub fn {fn_name}_on_conn(conn: &::rusqlite::Connection{params_sig}) -> Result<Vec<{model}>, String> {{\n    let mut stmt = conn.prepare_cached({prim_c}).map_err(|e| format!(\"prepare `{fn_name}`: {{e}}\"))?;\n    let __idx = ModelIdx{model}::from_stmt(&stmt).map_err(|e| format!(\"query `{fn_name}` cols: {{e}}\"))?;");
    emit_sqlite_plan_bind(args, &p.primary_sql.sqlite_order, &[], "    ", out);
    let _ = writeln!(out, "    let rows = stmt.query_map(bound, |r| decode_model_{snake}_idx(r, &__idx)).map_err(|e| format!(\"query `{fn_name}`: {{e}}\"))?;\n    let mut out = Vec::new();\n    for item in rows {{ out.push(item.map_err(|e| format!(\"query `{fn_name}` row: {{e}}\"))?); }}\n    Ok(out)\n}}\n");
    emit_sqlite_read_wrapper(fn_name, params_sig, params_arg, &format!("Vec<{model}>"), has_read_replica, enable_otel, out);
}

/// Emit MySQL `FindBatch` functions (`<fn>_on_tx` and async `<fn>`).
pub(crate) fn emit_mysql_find_batch_fn(p: &ModelQueryPlan, prim_c: &str, params_sig: &str, params_arg: &str, args: &[ModelParamSpec], has_read_replica: bool, enable_otel: bool, out: &mut String) {
    let (fn_name, model, snake) = (&p.spec.fn_name, &p.spec.model, to_snake(&p.spec.model));
    emit_mysql_on_tx_header(fn_name, params_sig, &format!("Vec<{model}>"), out);
    emit_mysql_plan_bind(prim_c, args, &p.primary_sql.mysql_order, &[], out);
    let _ = writeln!(out, "    let rows = q.fetch_all(exec).await.map_err(|e| format!(\"query `{fn_name}`: {{e}}\"))?;");
    emit_mysql_decode_rows("rows", &format!("ModelIdx{model}"), &format!("decode_model_{snake}_idx"), fn_name, "items", out);
    let _ = writeln!(out, "    Ok(items)\n}}\n");
    emit_mysql_read_pool_wrapper(fn_name, params_sig, params_arg, &format!("Vec<{model}>"), has_read_replica, enable_otel, out);
}

/// Emit PostgreSQL `FindBatch` functions (`<fn>_on_tx` and async `<fn>`).
pub(crate) fn emit_pg_find_batch_fn(p: &ModelQueryPlan, prim_c: &str, params_sig: &str, params_arg: &str, args: &[ModelParamSpec], has_read_replica: bool, enable_otel: bool, out: &mut String) {
    let (fn_name, model, snake) = (&p.spec.fn_name, &p.spec.model, to_snake(&p.spec.model));
    emit_pg_on_tx_header(fn_name, params_sig, &format!("Vec<{model}>"), out);
    emit_pg_plan_bind(prim_c, args, &p.primary_sql.pg_order, &[], out);
    let _ = writeln!(out, "    let rows = q.fetch_all(exec).await.map_err(|e| format!(\"query `{fn_name}`: {{e}}\"))?;\n    rows.iter().map(decode_model_{snake}).collect::<Result<Vec<_>, _>>().map_err(|e| format!(\"query `{fn_name}` decode: {{e}}\"))\n}}\n");
    emit_pg_read_pool_wrapper(fn_name, params_sig, params_arg, &format!("Vec<{model}>"), has_read_replica, enable_otel, out);
}

fn emit_nested_writers_for(adapter: R2Adapter, ir: &SqlIr, out: &mut String) {
    for m in &ir.models {
        if m.nested_attributes.is_empty() { continue; }
        let Some(pt) = model_table(m, ir.schema.as_ref()) else { continue; };
        let (parent_pk, parent_pk_ty) = model_primary_key(pt);
        let Some(parent_pk_col) = pt.columns.iter().find(|c| c.name == parent_pk) else { continue; };
        let parent_rust = m.rust_name();
        let parent_slug = to_snake(&parent_rust);
        let parent_pk_rf = rust_field_ident(parent_pk);
        let parent_lit = rust_str_lit(&parent_rust);
        for na in &m.nested_attributes {
            let Some(assoc) = m.find_assoc(&na.assoc_name) else { continue; };
            if !matches!(assoc.kind, AssocKind::HasMany | AssocKind::HasOne) { continue; }
            let Some(cm) = ir.models.iter().find(|c| c.name == assoc.target_model) else { continue; };
            let Some(ct) = model_table(cm, ir.schema.as_ref()) else { continue; };
            let cfields = table_to_record_fields(ct);
            let (child_pk, child_pk_ty) = model_primary_key(ct);
            let Some(child_pk_col) = ct.columns.iter().find(|c| c.name == child_pk) else { continue; };
            let fk_col_spec = ct.columns.iter().find(|c| c.name == assoc.foreign_key);
            let fk_ty = fk_col_spec.map(|c| schema_col_to_scalar(c.col_type)).unwrap_or(ScalarType::I64);
            let fk_rust = fk_ty.as_rust();
            let child_rust = cm.rust_name();
            let child_slug = to_snake(&child_rust);
            let child_pk_rf = rust_field_ident(child_pk);
            let child_lit = rust_str_lit(&child_rust);
            let assoc_slug = col_method_slug(&na.assoc_name);
            let dto_ty = format!("{parent_rust}{}NestedAttr", to_pascal(&na.assoc_name));
            let ccols: Vec<&str> = cfields.iter().map(|f| f.name.as_str()).collect();
            let ccols_str = ccols.join(", ");
            let cpk_cast = child_pk_col.col_type.pg_bind_cast(child_pk_col.array_of);
            let fk_cast = fk_col_spec.map(|c| c.col_type.pg_bind_cast(c.array_of)).unwrap_or("");
            let cid_bind = if child_pk_ty == ScalarType::String { "cid.as_str()" } else { "*cid" };
            let cid_destroy = if child_pk_col.nullable { "Some(cid.clone())" } else if child_pk_ty == ScalarType::String { "cid.as_str()" } else { "*cid" };
            let pid_bind = if fk_ty == ScalarType::String { "parent_id.as_str()" } else { "parent_id" };
            let pid_val = if fk_ty == ScalarType::String { "parent_id.clone()" } else { "parent_id" };
            let child_pk_assign = if child_pk_col.nullable { "Some(new_id)" } else { "new_id" };
            let parent_pk_assign = if parent_pk_col.nullable { "Some(new_id)" } else { "new_id" };
            let parent_id_expr = match (parent_pk_ty, parent_pk_col.nullable, fk_ty) {
                (ScalarType::String, false, _) => format!("tracked.record.{parent_pk_rf}.clone()"),
                (ScalarType::String, true, _) => format!("tracked.record.{parent_pk_rf}.clone().unwrap_or_default()"),
                (_, true, ft) => format!("tracked.record.{parent_pk_rf}.unwrap_or_default() as {}", ft.as_rust()),
                (pt_ty, false, ft) if pt_ty != ft => format!("tracked.record.{parent_pk_rf} as {}", ft.as_rust()),
                _ => format!("tracked.record.{parent_pk_rf}"),
            };
            let (sync_sig, aw, exec_arg, fn_suf) = match adapter {
                R2Adapter::Sqlite => (format!("pub fn sync_nested_{parent_slug}_{assoc_slug}_on_conn(conn: &::rusqlite::Connection, parent_id: {fk_rust}, items: &[{dto_ty}]) -> Result<(), LifecycleError>"), "", "conn", "on_conn"),
                R2Adapter::Mysql => (format!("pub async fn sync_nested_{parent_slug}_{assoc_slug}_on_tx(conn: &mut ::sqlx::mysql::MySqlConnection, parent_id: {fk_rust}, items: &[{dto_ty}]) -> Result<(), LifecycleError>"), ".await", "&mut *conn", "on_tx"),
                R2Adapter::Pg => (format!("pub async fn sync_nested_{parent_slug}_{assoc_slug}_on_tx(conn: &mut ::sqlx::postgres::PgConnection, parent_id: {fk_rust}, items: &[{dto_ty}]) -> Result<(), LifecycleError>"), ".await", "&mut *conn", "on_tx"),
            };
            let _ = writeln!(out, "#[allow(dead_code)]\n{sync_sig} {{");
            if let Some(lim) = na.limit {
                let msg = rust_str_lit(&format!("is too long (maximum is {lim})"));
                let _ = writeln!(out, "    let active_count = items.iter().filter(|it| !it.is_destroyed() && !it.should_reject()).count();\n    if active_count > {lim} {{ let mut errs = ValidationErrors::new(); errs.add({}, {msg}); return Err(LifecycleError::Invalid(errs)); }}", rust_str_lit(&na.assoc_name));
            }
            let _ = writeln!(out, "    for item in items {{\n        if item.is_destroyed() {{\n            if let Some(ref cid) = item.id {{");
            emit_nested_verify_owner(adapter, &ct.name, child_pk, cpk_cast, &assoc.foreign_key, fk_cast, cid_bind, pid_bind, out);
            let _ = writeln!(out, "                destroy_record_{child_slug}_{fn_suf}({exec_arg}, {cid_destroy}){aw}.map_err(LifecycleError::Failed)?;\n            }}\n            continue;\n        }}\n        if item.should_reject() {{ continue; }}");
            let _ = writeln!(out, "        if let Some(ref cid) = item.id {{");
            emit_nested_load_by_id(adapter, &ct.name, &ccols_str, child_pk, cpk_cast, &assoc.foreign_key, fk_cast, &child_rust, &child_slug, cid_bind, pid_bind, out);
            let _ = writeln!(out, "            let mut tracked = {child_rust}Tracked::new(existing);\n            item.apply_to_tracked(&mut tracked);\n            let (is_create, around_mask) = tracked.run_save_before_persist(ValidationContext::Update)?;\n            let updated = update_dirty_{child_slug}_{fn_suf}({exec_arg}, &tracked){aw}.map_err(|e| map_persist_err_for({child_lit}, e))?;\n            if updated > 0 {{ tracked.bump_lock_version(); }}\n            tracked.run_save_after_persist(is_create, around_mask)?;\n        }} else {{");
            if na.update_only {
                emit_nested_load_update_only(adapter, &ct.name, &ccols_str, &assoc.foreign_key, fk_cast, &child_rust, &child_slug, pid_bind, out);
                let _ = writeln!(out, "            if let Some(existing) = existing_opt {{\n                let mut tracked = {child_rust}Tracked::new(existing);\n                item.apply_to_tracked(&mut tracked);\n                let (is_create, around_mask) = tracked.run_save_before_persist(ValidationContext::Update)?;\n                let updated = update_dirty_{child_slug}_{fn_suf}({exec_arg}, &tracked){aw}.map_err(|e| map_persist_err_for({child_lit}, e))?;\n                if updated > 0 {{ tracked.bump_lock_version(); }}\n                tracked.run_save_after_persist(is_create, around_mask)?;\n                continue;\n            }}");
            }
            let _ = writeln!(out, "            let mut tracked = item.to_child_record({pid_val}).track_new();\n            let (is_create, around_mask) = tracked.run_save_before_persist(ValidationContext::Create)?;\n            let new_id = insert_record_{child_slug}_{fn_suf}({exec_arg}, &tracked.record){aw}.map_err(|e| map_persist_err_for({child_lit}, e))?;\n            tracked.record.{child_pk_rf} = {child_pk_assign};\n            tracked.run_save_after_persist(is_create, around_mask)?;\n        }}\n    }}\n    Ok(())\n}}\n");
            emit_save_with_nested(adapter, &parent_rust, &parent_slug, &assoc_slug, &dto_ty, &parent_lit, &parent_pk_rf, parent_pk_assign, &parent_id_expr, out);
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn emit_nested_verify_owner(adapter: R2Adapter, tbl: &str, pk: &str, pk_cast: &str, fk: &str, fk_cast: &str, cid_bind: &str, pid_bind: &str, out: &mut String) {
    match adapter {
        R2Adapter::Sqlite => {
            let sql = rust_str_lit(&format!("SELECT 1 FROM {tbl} WHERE {pk} = ?1 AND {fk} = ?2"));
            let _ = writeln!(out, "                match conn.query_row({sql}, ({cid_bind}, {pid_bind}), |_| Ok(())) {{\n                    Ok(()) => {{}}\n                    Err(::rusqlite::Error::QueryReturnedNoRows) => return Err(LifecycleError::Failed(\"sync_nested child not found for parent\".to_string())),\n                    Err(e) => return Err(LifecycleError::Failed(format!(\"sync_nested verify owner: {{e}}\"))),\n                }}");
        }
        R2Adapter::Mysql | R2Adapter::Pg => {
            let sql = if matches!(adapter, R2Adapter::Pg) {
                rust_str_lit(&format!("SELECT 1 FROM {tbl} WHERE {pk} = $1{pk_cast} AND {fk} = $2{fk_cast}"))
            } else {
                rust_str_lit(&format!("SELECT 1 FROM {tbl} WHERE {pk} = ? AND {fk} = ?"))
            };
            let _ = writeln!(out, "                let _ = ::sqlx::query({sql}).bind({cid_bind}).bind({pid_bind}).fetch_optional(&mut *conn).await.map_err(|e| LifecycleError::Failed(format!(\"sync_nested verify owner: {{e}}\")))?.ok_or_else(|| LifecycleError::Failed(\"sync_nested child not found for parent\".to_string()))?;");
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn emit_nested_load_by_id(adapter: R2Adapter, tbl: &str, cols: &str, pk: &str, pk_cast: &str, fk: &str, fk_cast: &str, child_rust: &str, child_slug: &str, cid_bind: &str, pid_bind: &str, out: &mut String) {
    match adapter {
        R2Adapter::Sqlite => {
            let sql = rust_str_lit(&format!("SELECT {cols} FROM {tbl} WHERE {pk} = ?1 AND {fk} = ?2"));
            let _ = writeln!(out, "            let existing: {child_rust} = {{\n                let mut stmt = conn.prepare_cached({sql}).map_err(|e| LifecycleError::Failed(format!(\"sync_nested prepare: {{e}}\")))?;\n                let __idx = ModelIdx{child_rust}::from_stmt(&stmt).map_err(|e| LifecycleError::Failed(format!(\"sync_nested cols: {{e}}\")))?;\n                stmt.query_row(({cid_bind}, {pid_bind}), |r| decode_model_{child_slug}_idx(r, &__idx)).map_err(|e| LifecycleError::Failed(format!(\"sync_nested load child: {{e}}\")))?\n            }};");
        }
        R2Adapter::Mysql | R2Adapter::Pg => {
            let sql = if matches!(adapter, R2Adapter::Pg) {
                rust_str_lit(&format!("SELECT {cols} FROM {tbl} WHERE {pk} = $1{pk_cast} AND {fk} = $2{fk_cast}"))
            } else {
                rust_str_lit(&format!("SELECT {cols} FROM {tbl} WHERE {pk} = ? AND {fk} = ?"))
            };
            let _ = writeln!(out, "            let row = ::sqlx::query({sql}).bind({cid_bind}).bind({pid_bind}).fetch_optional(&mut *conn).await.map_err(|e| LifecycleError::Failed(format!(\"sync_nested load child: {{e}}\")))?.ok_or_else(|| LifecycleError::Failed(\"sync_nested child not found for parent\".to_string()))?;\n            let existing = decode_model_{child_slug}(&row).map_err(|e| LifecycleError::Failed(format!(\"sync_nested decode: {{e}}\")))?;");
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn emit_nested_load_update_only(adapter: R2Adapter, tbl: &str, cols: &str, fk: &str, fk_cast: &str, child_rust: &str, child_slug: &str, pid_bind: &str, out: &mut String) {
    match adapter {
        R2Adapter::Sqlite => {
            let sql = rust_str_lit(&format!("SELECT {cols} FROM {tbl} WHERE {fk} = ?1 LIMIT 1"));
            let _ = writeln!(out, "            let existing_opt: Option<{child_rust}> = {{\n                let mut stmt = conn.prepare_cached({sql}).map_err(|e| LifecycleError::Failed(format!(\"sync_nested prepare: {{e}}\")))?;\n                let __idx = ModelIdx{child_rust}::from_stmt(&stmt).map_err(|e| LifecycleError::Failed(format!(\"sync_nested cols: {{e}}\")))?;\n                match stmt.query_row(({pid_bind},), |r| decode_model_{child_slug}_idx(r, &__idx)) {{ Ok(v) => Some(v), Err(::rusqlite::Error::QueryReturnedNoRows) => None, Err(e) => return Err(LifecycleError::Failed(format!(\"sync_nested load: {{e}}\"))) }}\n            }};");
        }
        R2Adapter::Mysql | R2Adapter::Pg => {
            let ph = if matches!(adapter, R2Adapter::Pg) { format!("$1{fk_cast}") } else { "?".to_string() };
            let sql = rust_str_lit(&format!("SELECT {cols} FROM {tbl} WHERE {fk} = {ph} LIMIT 1"));
            let _ = writeln!(out, "            let existing_opt: Option<{child_rust}> = match ::sqlx::query({sql}).bind({pid_bind}).fetch_optional(&mut *conn).await.map_err(|e| LifecycleError::Failed(format!(\"sync_nested load: {{e}}\")))? {{ Some(ref row) => Some(decode_model_{child_slug}(row).map_err(|e| LifecycleError::Failed(format!(\"sync_nested decode: {{e}}\")))?), None => None }};");
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn emit_save_with_nested(adapter: R2Adapter, parent_rust: &str, parent_slug: &str, assoc_slug: &str, dto_ty: &str, parent_lit: &str, parent_pk_rf: &str, parent_pk_assign: &str, parent_id_expr: &str, out: &mut String) {
    let _ = writeln!(out, "#[allow(dead_code)]\npub async fn save_with_nested_{parent_slug}_{assoc_slug}(handle: &DbHandle, tracked: &mut {parent_rust}Tracked, items: &[{dto_ty}]) -> Result<(), LifecycleError> {{");
    let _ = writeln!(out, "    guard_write_role(current_db_role()).map_err(LifecycleError::Failed)?;\n    let ctx = if tracked.is_persisted() {{ ValidationContext::Update }} else {{ ValidationContext::Create }};\n    let ev = if tracked.is_persisted() {{ \"update\" }} else {{ \"create\" }};\n    let __prev_pk = tracked.record.{parent_pk_rf}.clone();\n    let mut __pk_assigned = false;\n    let mut parent_updated = false;");
    match adapter {
        R2Adapter::Sqlite => {
            let _ = writeln!(out, "    let _gate = handle.writer_gate.acquire().await;\n    let mut lc_err: Option<LifecycleError> = None;\n    let tx_res = handle.with_tx(|conn| {{\n        let step = (|| -> Result<(), LifecycleError> {{\n            let (is_create, around_mask) = tracked.run_save_before_persist(ctx)?;\n            if is_create {{\n                let new_id = insert_record_{parent_slug}_on_conn(conn, &tracked.record).map_err(|e| map_persist_err_for({parent_lit}, e))?;\n                tracked.record.{parent_pk_rf} = {parent_pk_assign};\n                __pk_assigned = true;\n            }} else {{\n                let n = update_dirty_{parent_slug}_on_conn(conn, tracked).map_err(|e| map_persist_err_for({parent_lit}, e))?;\n                parent_updated = n > 0;\n            }}\n            tracked.run_save_after_persist(is_create, around_mask)?;\n            let parent_id = {parent_id_expr};\n            sync_nested_{parent_slug}_{assoc_slug}_on_conn(conn, parent_id, items)?;\n            Ok(())\n        }})();\n        match step {{ Ok(()) => Ok(()), Err(err) => {{ lc_err = Some(err); Err(\"__r2r_nested_rollback\".to_string()) }} }}\n    }});");
            let _ = writeln!(out, "    match tx_res {{\n        Ok(()) => {{ if parent_updated {{ tracked.bump_lock_version(); }} tracked.commit_and_run_after_commit(ev) }}\n        Err(e) => {{ if __pk_assigned {{ tracked.record.{parent_pk_rf} = __prev_pk; }} let err = lc_err.unwrap_or_else(|| LifecycleError::Failed(e)); if !matches!(err, LifecycleError::Invalid(_)) {{ let _ = tracked.run_after_rollback(ev); }} Err(err) }}\n    }}\n}}\n");
        }
        R2Adapter::Mysql | R2Adapter::Pg => {
            let _ = writeln!(out, "    let mut tx = handle.begin_tx().await.map_err(LifecycleError::Failed)?;\n    let step: Result<(), LifecycleError> = async {{\n        let (is_create, around_mask) = tracked.run_save_before_persist(ctx)?;\n        if is_create {{\n            let new_id = insert_record_{parent_slug}_on_tx(&mut *tx, &tracked.record).await.map_err(|e| map_persist_err_for({parent_lit}, e))?;\n            tracked.record.{parent_pk_rf} = {parent_pk_assign};\n            __pk_assigned = true;\n        }} else {{\n            let n = update_dirty_{parent_slug}_on_tx(&mut *tx, tracked).await.map_err(|e| map_persist_err_for({parent_lit}, e))?;\n            parent_updated = n > 0;\n        }}\n        tracked.run_save_after_persist(is_create, around_mask)?;\n        let parent_id = {parent_id_expr};\n        sync_nested_{parent_slug}_{assoc_slug}_on_tx(&mut *tx, parent_id, items).await?;\n        Ok(())\n    }}.await;");
            let _ = writeln!(out, "    match step {{\n        Ok(()) => {{\n            if let Err(e) = tx.commit().await {{ if __pk_assigned {{ tracked.record.{parent_pk_rf} = __prev_pk; }} let _ = tracked.run_after_rollback(ev); return Err(LifecycleError::Failed(format!(\"save_with_nested commit: {{e}}\"))); }}\n            if parent_updated {{ tracked.bump_lock_version(); }}\n            tracked.commit_and_run_after_commit(ev)\n        }}\n        Err(err) => {{ drop(tx); if __pk_assigned {{ tracked.record.{parent_pk_rf} = __prev_pk; }} if !matches!(err, LifecycleError::Invalid(_)) {{ let _ = tracked.run_after_rollback(ev); }} Err(err) }}\n    }}\n}}\n");
        }
    }
}

/// Emit SQLite `sync_nested_*` and `save_with_nested_*` helpers.
pub(crate) fn emit_sqlite_nested_writers(ir: &SqlIr, out: &mut String) {
    emit_nested_writers_for(R2Adapter::Sqlite, ir, out);
}

/// Emit MySQL `sync_nested_*` and `save_with_nested_*` helpers.
pub(crate) fn emit_mysql_nested_writers(ir: &SqlIr, out: &mut String) {
    emit_nested_writers_for(R2Adapter::Mysql, ir, out);
}

/// Emit PostgreSQL `sync_nested_*` and `save_with_nested_*` helpers.
pub(crate) fn emit_pg_nested_writers(ir: &SqlIr, out: &mut String) {
    emit_nested_writers_for(R2Adapter::Pg, ir, out);
}

pub(crate) fn pk_i64_expr(pk_col: &TableColumnSpec, expr: &str) -> String {
    let sc = schema_col_to_scalar(pk_col.col_type);
    match (sc, pk_col.nullable) {
        (ScalarType::I64 | ScalarType::I32, false) => format!("{expr} as i64"),
        (ScalarType::I64 | ScalarType::I32, true) => format!("{expr}.unwrap_or(0) as i64"),
        _ => "0i64".to_string(),
    }
}
