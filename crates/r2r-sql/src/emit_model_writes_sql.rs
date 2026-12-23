use crate::emit_model_encrypts::{attach_filter_encrypts, param_encrypt_for_col};
use crate::emit_model_sql::{
    append_order, append_where_dialect, build_join_clause, dedup_filter_args, make_synth,
    make_synth_dialects, ModelParamSpec, ModelQueryPlan, SqlDialect, SynthesizedSql,
};
use crate::ir::{RecordFieldSpec, SqlIr};
use crate::model::{
    model_primary_key, model_table, AggregateFn, DestroyStep, InsertFromExpr, ModelQueryKind,
    ModelQuerySpec, ModelSpec,
};
use crate::schema::TableSpec;
use r2r_core::types::ScalarType;
use std::collections::{BTreeMap, BTreeSet};

/// Synthesize extended read (`Exists`, `First`, `Pick`, `Pluck`, `Aggregate`) and write
/// (`UpsertAll`, `Insert`, `InsertFrom`, `UpdateAll`, `DeleteAll`, `Destroy`) query plans.
#[allow(clippy::too_many_arguments)]
pub(crate) fn synthesize_extended_query(
    mq: &ModelQuerySpec,
    model: &ModelSpec,
    pk_col: &str,
    pk_ty: ScalarType,
    fields: Vec<RecordFieldSpec>,
    upper: &str,
    params_name: &str,
    model_map: &BTreeMap<&str, &ModelSpec>,
    ir: &SqlIr,
) -> Option<ModelQueryPlan> {
    let make_plan = |primary_sql: SynthesizedSql,
                     params: Vec<ModelParamSpec>,
                     extra_sqls: Vec<SynthesizedSql>,
                     destroy_steps: Vec<DestroyStep>,
                     scalar_field: Option<RecordFieldSpec>,
                     aggregate_ty: Option<ScalarType>| ModelQueryPlan {
        spec: mq.clone(),
        model_table: model.table.clone(),
        model_encrypts: model.encrypts.clone(), model_digests: model.digests.clone(),
        eager_encrypts: Vec::new(),
        pk_col: pk_col.to_string(),
        fields: fields.clone(),
        eager_assoc: None,
        includes_assoc: None,
        preload_nodes: Vec::new(),
        group_row_struct: None,
        params_struct: (!params.is_empty()).then_some((params_name.to_string(), params)),
        primary_sql,
        secondary_sql: None,
        extra_sqls,
        destroy_steps,
        scalar_field,
        aggregate_ty,
    };

    let table = model_table(model, ir.schema.as_ref());
    match &mq.kind {
        ModelQueryKind::UpsertAll { columns, conflict_cols, update_cols } => {
            let canon_vals: Vec<String> = columns.iter().map(|c| format!(":{c}")).collect();
            let canon_sql = format!("INSERT INTO {} ({}) VALUES ({})", model.table, columns.join(", "), canon_vals.join(", "));
            let sqlite_vals: Vec<String> = (1..=columns.len()).map(|i| format!("?{i}")).collect();
            let sqlite_sql = if update_cols.is_empty() {
                if conflict_cols.is_empty() {
                    format!("INSERT OR IGNORE INTO {} ({}) VALUES ({})", model.table, columns.join(", "), sqlite_vals.join(", "))
                } else {
                    format!("INSERT INTO {} ({}) VALUES ({}) ON CONFLICT({}) DO NOTHING", model.table, columns.join(", "), sqlite_vals.join(", "), conflict_cols.join(", "))
                }
            } else {
                let sets: Vec<String> = update_cols.iter().map(|c| format!("{c} = excluded.{c}")).collect();
                format!("INSERT INTO {} ({}) VALUES ({}) ON CONFLICT({}) DO UPDATE SET {}", model.table, columns.join(", "), sqlite_vals.join(", "), conflict_cols.join(", "), sets.join(", "))
            };
            let mysql_vals: Vec<&str> = vec!["?"; columns.len()];
            let mysql_sql = if update_cols.is_empty() {
                format!("INSERT IGNORE INTO {} ({}) VALUES ({})", model.table, columns.join(", "), mysql_vals.join(", "))
            } else {
                let sets: Vec<String> = update_cols.iter().map(|c| format!("{c} = VALUES({c})")).collect();
                format!("INSERT INTO {} ({}) VALUES ({}) ON DUPLICATE KEY UPDATE {}", model.table, columns.join(", "), mysql_vals.join(", "), sets.join(", "))
            };
            let pg_vals: Vec<String> = columns.iter().enumerate().map(|(i, c)| format!("${}{}", i + 1, pg_col_cast(table, c))).collect();
            let pg_sql = if update_cols.is_empty() {
                if conflict_cols.is_empty() {
                    format!("INSERT INTO {} ({}) VALUES ({}) ON CONFLICT DO NOTHING", model.table, columns.join(", "), pg_vals.join(", "))
                } else {
                    format!("INSERT INTO {} ({}) VALUES ({}) ON CONFLICT ({}) DO NOTHING", model.table, columns.join(", "), pg_vals.join(", "), conflict_cols.join(", "))
                }
            } else {
                let sets: Vec<String> = update_cols.iter().map(|c| format!("{c} = EXCLUDED.{c}")).collect();
                format!("INSERT INTO {} ({}) VALUES ({}) ON CONFLICT ({}) DO UPDATE SET {}", model.table, columns.join(", "), pg_vals.join(", "), conflict_cols.join(", "), sets.join(", "))
            };
            let primary_sql = SynthesizedSql {
                const_name: format!("SQL_{upper}"),
                query_name: mq.fn_name.clone(),
                kind_is_execute: true,
                placeholders: columns.clone(),
                sql: canon_sql,
                sqlite_sql,
                sqlite_order: columns.clone(),
                mysql_sql,
                mysql_order: columns.clone(),
                mysql_shallow_sql: None,
                pg_sql,
                pg_order: columns.clone(),
                return_type: "u64".to_string(),
                expected_columns: Vec::new(),
            };
            Some(make_plan(primary_sql, Vec::new(), Vec::new(), Vec::new(), None, None))
        }
        ModelQueryKind::Exists { filters, joins } => {
            let (join_sql, alias_map) = build_join_clause(model, pk_col, joins, model_map, ir);
            let qual = (!joins.is_empty()).then_some(model.table.as_str());
            let primary_sql = make_synth_dialects(&format!("SQL_{upper}"), &mq.fn_name, false, |d| {
                let mut inner = format!("SELECT 1 FROM {}{join_sql}", model.table);
                append_where_dialect(&mut inner, qual, filters, &alias_map, d);
                format!("SELECT EXISTS({inner})")
            }, "bool".to_string(), Vec::new());
            let mut args = dedup_filter_args(filters, false, false, None);
            attach_filter_encrypts(model, filters, &mut args);
            Some(make_plan(primary_sql, args, Vec::new(), Vec::new(), None, None))
        }
        ModelQueryKind::First { filters, joins, order, bang } => {
            let (join_sql, alias_map) = build_join_clause(model, pk_col, joins, model_map, ir);
            let qual = (!joins.is_empty()).then_some(model.table.as_str());
            let cols: Vec<String> = fields.iter().map(|f| match qual {
                Some(t) => format!("{t}.{}", f.name),
                None => f.name.clone(),
            }).collect();
            let exp: Vec<String> = fields.iter().map(|f| f.name.clone()).collect();
            let ret_ty = if *bang { model.name.clone() } else { format!("Option<{}>", model.name) };
            let primary_sql = make_synth_dialects(&format!("SQL_{upper}"), &mq.fn_name, false, |d| {
                let mut sql = format!("SELECT {} FROM {}{join_sql}", cols.join(", "), model.table);
                append_where_dialect(&mut sql, qual, filters, &alias_map, d);
                append_order(&mut sql, qual, order);
                sql.push_str(" LIMIT 1");
                sql
            }, ret_ty, exp);
            let mut args = dedup_filter_args(filters, false, false, None);
            attach_filter_encrypts(model, filters, &mut args);
            Some(make_plan(primary_sql, args, Vec::new(), Vec::new(), None, None))
        }
        ModelQueryKind::Pick { column, filters, joins, order } => {
            let col_field = fields.iter().find(|f| f.name == *column)?.clone();
            let (join_sql, alias_map) = build_join_clause(model, pk_col, joins, model_map, ir);
            let qual = (!joins.is_empty()).then_some(model.table.as_str());
            let col_expr = match qual { Some(t) => format!("{t}.{column}"), None => column.clone() };
            let ret_ty = format!("Option<{}>", col_field.ty.as_rust());
            let primary_sql = make_synth_dialects(&format!("SQL_{upper}"), &mq.fn_name, false, |d| {
                let mut sql = format!("SELECT {col_expr} FROM {}{join_sql}", model.table);
                append_where_dialect(&mut sql, qual, filters, &alias_map, d);
                append_order(&mut sql, qual, order);
                sql.push_str(" LIMIT 1");
                sql
            }, ret_ty, vec![column.clone()]);
            let mut args = dedup_filter_args(filters, false, false, None);
            attach_filter_encrypts(model, filters, &mut args);
            Some(make_plan(primary_sql, args, Vec::new(), Vec::new(), Some(col_field), None))
        }
        ModelQueryKind::Pluck { column, distinct, filters, joins, order, has_limit } => {
            let col_field = fields.iter().find(|f| f.name == *column)?.clone();
            let (join_sql, alias_map) = build_join_clause(model, pk_col, joins, model_map, ir);
            let qual = (!joins.is_empty()).then_some(model.table.as_str());
            let col_expr = match qual { Some(t) => format!("{t}.{column}"), None => column.clone() };
            let distinct_kw = if *distinct { "DISTINCT " } else { "" };
            let ret_ty = format!("Vec<{}>", col_field.rust_type());
            let primary_sql = make_synth_dialects(&format!("SQL_{upper}"), &mq.fn_name, false, |d| {
                let mut sql = format!("SELECT {distinct_kw}{col_expr} FROM {}{join_sql}", model.table);
                append_where_dialect(&mut sql, qual, filters, &alias_map, d);
                append_order(&mut sql, qual, order);
                if *has_limit { sql.push_str(" LIMIT :limit"); }
                sql
            }, ret_ty, vec![column.clone()]);
            let mut args = dedup_filter_args(filters, *has_limit, false, None);
            attach_filter_encrypts(model, filters, &mut args);
            Some(make_plan(primary_sql, args, Vec::new(), Vec::new(), Some(col_field), None))
        }
        ModelQueryKind::Aggregate { func, column, filters, joins } => {
            let col_field = fields.iter().find(|f| f.name == *column)?.clone();
            let agg_ty = match (*func, col_field.ty) {
                (AggregateFn::Avg, _) | (_, ScalarType::F64) => ScalarType::F64,
                (_, ScalarType::I64 | ScalarType::I32) => ScalarType::I64,
                (_, ScalarType::Bool) => ScalarType::Bool,
                (_, ScalarType::String) => ScalarType::String,
            };
            let (join_sql, alias_map) = build_join_clause(model, pk_col, joins, model_map, ir);
            let qual = (!joins.is_empty()).then_some(model.table.as_str());
            let col_expr = match qual { Some(t) => format!("{t}.{column}"), None => column.clone() };
            let fn_sql = func.as_sql();
            let ret_ty = format!("Option<{}>", agg_ty.as_rust());
            let primary_sql = make_synth_dialects(&format!("SQL_{upper}"), &mq.fn_name, false, |d| {
                let expr = match (d, *func, agg_ty) {
                    (SqlDialect::Postgres, AggregateFn::Sum, ScalarType::I64) => format!("CAST(SUM({col_expr}) AS BIGINT)"),
                    (SqlDialect::Postgres, AggregateFn::Min | AggregateFn::Max, ScalarType::I64) if col_field.ty == ScalarType::I32 => format!("CAST({fn_sql}({col_expr}) AS BIGINT)"),
                    (SqlDialect::Postgres, AggregateFn::Avg | AggregateFn::Sum, ScalarType::F64) => format!("CAST({fn_sql}({col_expr}) AS DOUBLE PRECISION)"),
                    (SqlDialect::Mysql, AggregateFn::Sum, ScalarType::I64) => format!("CAST(SUM({col_expr}) AS SIGNED)"),
                    (SqlDialect::Mysql, AggregateFn::Min | AggregateFn::Max, ScalarType::I64) if col_field.ty == ScalarType::I32 => format!("CAST({fn_sql}({col_expr}) AS SIGNED)"),
                    (SqlDialect::Mysql, AggregateFn::Avg | AggregateFn::Sum, ScalarType::F64) => format!("CAST({fn_sql}({col_expr}) AS DOUBLE)"),
                    _ => format!("{fn_sql}({col_expr})"),
                };
                let mut sql = format!("SELECT {expr} FROM {}{join_sql}", model.table);
                append_where_dialect(&mut sql, qual, filters, &alias_map, d);
                sql
            }, ret_ty, Vec::new());
            let mut args = dedup_filter_args(filters, false, false, None);
            attach_filter_encrypts(model, filters, &mut args);
            Some(make_plan(primary_sql, args, Vec::new(), Vec::new(), Some(col_field), Some(agg_ty)))
        }
        ModelQueryKind::Insert { columns, returning_col, on_duplicate_skip } => {
            let ret_field = returning_col.as_ref().and_then(|rc| fields.iter().find(|f| f.name == *rc).cloned());
            let ret_ty = match (&ret_field, *on_duplicate_skip) {
                (Some(rf), true) => format!("Option<{}>", rf.ty.as_rust()),
                (Some(rf), false) => rf.rust_type(),
                (None, _) => "u64".to_string(),
            };
            let mut cols_vec: Vec<String> = columns.clone();
            let mut vals: Vec<String> = columns.iter().map(|c| format!(":{c}")).collect();
            let mut pg_vals: Vec<String> = columns.iter().map(|c| format!(":{c}{}", pg_col_cast(table, c))).collect();
            if let Some((col, lit)) = crate::model_ext::sti_insert_literal(model, columns) {
                cols_vec.push(col);
                vals.push(lit.clone());
                pg_vals.push(lit);
            }
            let cols_str = cols_vec.join(", ");
            let vals_str = vals.join(", ");
            let pg_vals_str = pg_vals.join(", ");
            let ret_clause = returning_col.as_ref().map(|rc| format!(" RETURNING {rc}")).unwrap_or_default();
            let primary_sql = make_synth_dialects(&format!("SQL_{upper}"), &mq.fn_name, returning_col.is_none(), |d| {
                match d {
                    SqlDialect::Sqlite => {
                        let kw = if *on_duplicate_skip { "INSERT OR IGNORE" } else { "INSERT" };
                        format!("{kw} INTO {} ({cols_str}) VALUES ({vals_str}){ret_clause}", model.table)
                    }
                    SqlDialect::Mysql => {
                        let kw = if *on_duplicate_skip { "INSERT IGNORE" } else { "INSERT" };
                        format!("{kw} INTO {} ({cols_str}) VALUES ({vals_str})", model.table)
                    }
                    SqlDialect::Canon => {
                        let conflict = if *on_duplicate_skip { " ON CONFLICT DO NOTHING" } else { "" };
                        format!("INSERT INTO {} ({cols_str}) VALUES ({vals_str}){conflict}{ret_clause}", model.table)
                    }
                    SqlDialect::Postgres => {
                        let conflict = if *on_duplicate_skip { " ON CONFLICT DO NOTHING" } else { "" };
                        format!("INSERT INTO {} ({cols_str}) VALUES ({pg_vals_str}){conflict}{ret_clause}", model.table)
                    }
                }
            }, ret_ty, Vec::new());
            let mut args = Vec::with_capacity(columns.len());
            for c in columns {
                if let Some(f) = fields.iter().find(|f| f.name == *c) {
                    args.push(ModelParamSpec { name: c.clone(), ty: f.ty, optional: f.optional, encrypt: param_encrypt_for_col(model, c) });
                }
            }
            Some(make_plan(primary_sql, args, Vec::new(), Vec::new(), ret_field, None))
        }
        ModelQueryKind::InsertFrom { source_model, source_filters, source_joins, dest_columns, select_exprs, on_duplicate_skip } => {
            let src = model_map.get(source_model.as_str()).copied()?;
            let src_pk = model_table(src, ir.schema.as_ref()).map(|t| model_primary_key(t).0).unwrap_or("id");
            let (join_sql, alias_map) = build_join_clause(src, src_pk, source_joins, model_map, ir);
            let qual = (!source_joins.is_empty()).then_some(src.table.as_str());
            let proj: Vec<String> = select_exprs.iter().map(|e| match e {
                InsertFromExpr::Column(c) => match qual { Some(t) => format!("{t}.{c}"), None => c.clone() },
                InsertFromExpr::Param { name, .. } => format!(":{name}"),
                InsertFromExpr::Now => "CURRENT_TIMESTAMP".to_string(),
            }).collect();
            let dest_cols = dest_columns.join(", ");
            let proj_str = proj.join(", ");
            let primary_sql = make_synth_dialects(&format!("SQL_{upper}"), &mq.fn_name, true, |d| {
                let mut sql = match d {
                    SqlDialect::Sqlite => {
                        let kw = if *on_duplicate_skip { "INSERT OR IGNORE" } else { "INSERT" };
                        format!("{kw} INTO {} ({dest_cols}) SELECT {proj_str} FROM {}{join_sql}", model.table, src.table)
                    }
                    SqlDialect::Mysql => {
                        let kw = if *on_duplicate_skip { "INSERT IGNORE" } else { "INSERT" };
                        format!("{kw} INTO {} ({dest_cols}) SELECT {proj_str} FROM {}{join_sql}", model.table, src.table)
                    }
                    SqlDialect::Canon | SqlDialect::Postgres => {
                        format!("INSERT INTO {} ({dest_cols}) SELECT {proj_str} FROM {}{join_sql}", model.table, src.table)
                    }
                };
                append_where_dialect(&mut sql, qual, source_filters, &alias_map, d);
                if *on_duplicate_skip && matches!(d, SqlDialect::Canon | SqlDialect::Postgres) {
                    sql.push_str(" ON CONFLICT DO NOTHING");
                }
                sql
            }, "u64".to_string(), Vec::new());
            let mut seen = BTreeSet::new();
            let mut args = Vec::new();
            for expr in select_exprs {
                if let InsertFromExpr::Param { name, ty } = expr {
                    if seen.insert(name.clone()) {
                        args.push(ModelParamSpec { name: name.clone(), ty: *ty, optional: false, encrypt: None });
                    }
                }
            }
            let mut fargs = dedup_filter_args(source_filters, false, false, None);
            attach_filter_encrypts(src, source_filters, &mut fargs);
            for fa in fargs {
                if seen.insert(fa.name.clone()) {
                    args.push(fa);
                }
            }
            Some(make_plan(primary_sql, args, Vec::new(), Vec::new(), None, None))
        }
        ModelQueryKind::UpdateAll { set_columns, touch_updated_at, filters } => {
            let add_touch = *touch_updated_at && !set_columns.iter().any(|c| c == "updated_at");
            let mut sets: Vec<String> = set_columns.iter().map(|c| format!("{c} = :set_{c}")).collect();
            let mut pg_sets: Vec<String> = set_columns.iter().map(|c| format!("{c} = :set_{c}{}", pg_col_cast(table, c))).collect();
            if add_touch {
                sets.push("updated_at = CURRENT_TIMESTAMP".to_string());
                pg_sets.push("updated_at = CURRENT_TIMESTAMP".to_string());
            }
            let set_clause = sets.join(", ");
            let pg_set_clause = pg_sets.join(", ");
            let empty_alias = BTreeMap::new();
            let primary_sql = make_synth_dialects(&format!("SQL_{upper}"), &mq.fn_name, true, |d| {
                let sc = if d == SqlDialect::Postgres { pg_set_clause.as_str() } else { set_clause.as_str() };
                let mut sql = format!("UPDATE {} SET {sc}", model.table);
                append_where_dialect(&mut sql, None, filters, &empty_alias, d);
                sql
            }, "u64".to_string(), Vec::new());
            let mut seen = BTreeSet::new();
            let mut args = Vec::new();
            for c in set_columns {
                if let Some(f) = fields.iter().find(|f| f.name == *c) {
                    let pname = format!("set_{c}");
                    if seen.insert(pname.clone()) {
                        args.push(ModelParamSpec { name: pname, ty: f.ty, optional: f.optional, encrypt: param_encrypt_for_col(model, c) });
                    }
                }
            }
            let mut fargs = dedup_filter_args(filters, false, false, None);
            attach_filter_encrypts(model, filters, &mut fargs);
            for fa in fargs {
                if seen.insert(fa.name.clone()) {
                    args.push(fa);
                }
            }
            Some(make_plan(primary_sql, args, Vec::new(), Vec::new(), None, None))
        }
        ModelQueryKind::Becomes { filters, target_type } => {
            let escaped = target_type.replace('\'', "''");
            let empty_alias = BTreeMap::new();
            let primary_sql = make_synth_dialects(&format!("SQL_{upper}"), &mq.fn_name, true, |d| {
                let mut sql = format!("UPDATE {} SET type = '{escaped}'", model.table);
                append_where_dialect(&mut sql, None, filters, &empty_alias, d);
                sql
            }, "u64".to_string(), Vec::new());
            let mut args = dedup_filter_args(filters, false, false, None);
            attach_filter_encrypts(model, filters, &mut args);
            Some(make_plan(primary_sql, args, Vec::new(), Vec::new(), None, None))
        }
        ModelQueryKind::DeleteAll { filters } => {
            let empty_alias = BTreeMap::new();
            let primary_sql = make_synth_dialects(&format!("SQL_{upper}"), &mq.fn_name, true, |d| {
                let mut sql = format!("DELETE FROM {}", model.table);
                append_where_dialect(&mut sql, None, filters, &empty_alias, d);
                sql
            }, "u64".to_string(), Vec::new());
            let mut args = dedup_filter_args(filters, false, false, None);
            attach_filter_encrypts(model, filters, &mut args);
            Some(make_plan(primary_sql, args, Vec::new(), Vec::new(), None, None))
        }
        ModelQueryKind::Destroy => {
            let steps = crate::model_validate::build_destroy_plan(&model.name, ir).unwrap_or_default();
            let mut extra_sqls = Vec::with_capacity(steps.len());
            for (idx, step) in steps.iter().enumerate() {
                let cname = format!("SQL_{upper}_STEP_{idx}");
                let qname = format!("{}_step_{idx}", mq.fn_name);
                let (is_exec, sql, ret) = destroy_step_sql(step);
                extra_sqls.push(make_synth(&cname, &qname, is_exec, sql, ret.to_string(), Vec::new()));
            }
            let owner_sql = format!("DELETE FROM {} WHERE {pk_col} = :id", model.table);
            let primary_sql = make_synth(&format!("SQL_{upper}"), &mq.fn_name, true, owner_sql, "u64".to_string(), Vec::new());
            let args = vec![ModelParamSpec { name: "id".to_string(), ty: pk_ty, optional: false, encrypt: None }];
            Some(make_plan(primary_sql, args, extra_sqls, steps, None, None))
        }
        _ => None,
    }
}

fn pg_col_cast(table: Option<&TableSpec>, col_name: &str) -> &'static str {
    table
        .and_then(|t| t.columns.iter().find(|c| c.name == col_name))
        .map(|c| c.col_type.pg_bind_cast(c.array_of))
        .unwrap_or("")
}

fn poly_prefix(poly: &Option<(String, String)>) -> String {
    match poly {
        Some((col, ty)) => format!("{col} = '{}' AND ", ty.replace('\'', "''")),
        None => String::new(),
    }
}

fn destroy_step_sql(step: &DestroyStep) -> (bool, String, &'static str) {
    match step {
        DestroyStep::RestrictCheck { table, fk_col, poly_type_col, .. } => (
            false,
            format!("SELECT 1 FROM {table} WHERE {}{fk_col} = :id LIMIT 1", poly_prefix(poly_type_col)),
            "bool",
        ),
        DestroyStep::CascadeSubqueryRestrict { table, where_sql, .. } => (
            false,
            format!("SELECT 1 FROM {table} WHERE {where_sql} LIMIT 1"),
            "bool",
        ),
        DestroyStep::Nullify { table, fk_col, poly_type_col } => (
            true,
            format!("UPDATE {table} SET {fk_col} = NULL WHERE {}{fk_col} = :id", poly_prefix(poly_type_col)),
            "u64",
        ),
        DestroyStep::CascadeSubqueryNullify { table, fk_col, where_sql } => (
            true,
            format!("UPDATE {table} SET {fk_col} = NULL WHERE {where_sql}"),
            "u64",
        ),
        DestroyStep::DeleteChild { table, fk_col, poly_type_col } => (
            true,
            format!("DELETE FROM {table} WHERE {}{fk_col} = :id", poly_prefix(poly_type_col)),
            "u64",
        ),
        DestroyStep::CascadeSubqueryDelete { table, where_sql } => (
            true,
            format!("DELETE FROM {table} WHERE {where_sql}"),
            "u64",
        ),
    }
}
