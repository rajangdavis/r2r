use crate::emit::{rust_str_lit, to_pascal};
use crate::emit_model_writes_sql::synthesize_extended_query;
use crate::emit_stream::rewrite_placeholders_to_sqlite_positional;
use crate::ir::{RecordFieldSpec, SqlIr};
use crate::model::{
    model_primary_key, model_table, table_to_record_fields, AssocKind, DestroyStep, FilterOp,
    JoinClause, JoinKind, ModelQueryKind, ModelQuerySpec, ModelSpec, OrderClause, WhereFilter,
};
use crate::pg_placeholders::rewrite_placeholders_to_pg_dollar;
use crate::reader::{extract_sql_placeholders, rewrite_placeholders_to_qmark};
use r2r_core::types::ScalarType;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

/// SQL dialect target used when synthesizing adapter-specific expressions such as `InIds`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SqlDialect {
    Canon,
    Sqlite,
    Mysql,
    Postgres,
}

/// One typed parameter field inside a synthesized `<FnName>Params` struct.
#[derive(Debug, Clone)]
pub(crate) struct ModelParamSpec {
    pub name: String,
    pub ty: ScalarType,
    pub optional: bool,
}

impl ModelParamSpec {
    pub fn rust_type(&self) -> String {
        if self.optional {
            format!("Option<{}>", self.ty.as_rust())
        } else {
            self.ty.as_rust().to_string()
        }
    }
}

/// One synthesized SQL statement derived from a `ModelQuerySpec`,
/// registered in `QUERY_SPECS` and verified in `prepare_all_queries`.
#[derive(Debug, Clone)]
pub(crate) struct SynthesizedSql {
    pub const_name: String,
    pub query_name: String,
    pub kind_is_execute: bool,
    pub sql: String,
    pub sqlite_sql: String,
    pub sqlite_order: Vec<String>,
    pub mysql_sql: String,
    pub mysql_order: Vec<String>,
    pub pg_sql: String,
    pub pg_order: Vec<String>,
    pub placeholders: Vec<String>,
    pub return_type: String,
    pub expected_columns: Vec<String>,
}

/// Resolved codegen plan for one `ModelQuerySpec`.
#[derive(Debug, Clone)]
pub(crate) struct ModelQueryPlan {
    pub spec: ModelQuerySpec,
    pub pk_col: String,
    pub fields: Vec<RecordFieldSpec>,
    pub eager_assoc: Option<(String, String, String, Vec<RecordFieldSpec>)>,
    pub includes_assoc: Option<(AssocKind, String, String, String, String, Vec<RecordFieldSpec>)>,
    pub group_row_struct: Option<(String, Vec<RecordFieldSpec>)>,
    pub params_struct: Option<(String, Vec<ModelParamSpec>)>,
    pub primary_sql: SynthesizedSql,
    pub secondary_sql: Option<SynthesizedSql>,
    pub extra_sqls: Vec<SynthesizedSql>,
    pub destroy_steps: Vec<DestroyStep>,
    pub scalar_field: Option<RecordFieldSpec>,
    pub aggregate_ty: Option<ScalarType>,
}

/// Synthesize all SQL constants, parameter structs, group row structs, and
/// `QUERY_SPECS` metadata for `ir.model_queries`.
pub(crate) fn synthesize_model_queries(ir: &SqlIr) -> Vec<ModelQueryPlan> {
    let model_map: BTreeMap<&str, &ModelSpec> =
        ir.models.iter().map(|m| (m.name.as_str(), m)).collect();
    let mut group_counts: BTreeMap<&str, usize> = BTreeMap::new();
    let mut plans = Vec::with_capacity(ir.model_queries.len());

    for mq in &ir.model_queries {
        let Some(model) = model_map.get(mq.model.as_str()).copied() else { continue; };
        let Some(tbl) = model_table(model, ir.schema.as_ref()) else { continue; };
        let fields = table_to_record_fields(tbl);
        let (pk_col, pk_ty) = model_primary_key(tbl);
        let upper = mq.fn_name.to_ascii_uppercase();
        let params_name = format!("{}Params", to_pascal(&mq.fn_name));

        let eager_name = match &mq.kind {
            ModelQueryKind::Find { eager_load }
            | ModelQueryKind::List { eager_load, .. }
            | ModelQueryKind::Paginate { eager_load, .. } => eager_load.as_deref(),
            _ => None,
        };
        let eager_assoc = eager_name.and_then(|aname| {
            let a = model.find_assoc(aname)?;
            let tm = model_map.get(a.target_model.as_str())?;
            let tt = model_table(tm, ir.schema.as_ref())?;
            Some((a.name.clone(), a.target_model.clone(), tt.name.clone(), table_to_record_fields(tt)))
        });
        let eager_fk = eager_name
            .and_then(|aname| model.find_assoc(aname))
            .map(|a| a.foreign_key.as_str());

        match &mq.kind {
            ModelQueryKind::Count { filters, joins, distinct } => {
                let (join_sql, alias_map) = build_join_clause(model, pk_col, joins, &model_map, ir);
                let qual = (!joins.is_empty()).then_some(model.table.as_str());
                let count_expr = if *distinct {
                    format!("COUNT(DISTINCT {}.{pk_col})", model.table)
                } else {
                    "COUNT(*)".to_string()
                };
                let primary_sql = make_synth_dialects(&format!("SQL_{upper}"), &mq.fn_name, false, |d| {
                    let mut sql = format!("SELECT {count_expr} FROM {}{join_sql}", model.table);
                    append_where_dialect(&mut sql, qual, filters, &alias_map, d);
                    sql
                }, "i64".to_string(), Vec::new());
                let args = dedup_filter_args(filters, false, false, None);
                plans.push(ModelQueryPlan {
                    spec: mq.clone(),
                    pk_col: pk_col.to_string(),
                    fields,
                    eager_assoc: None,
                    includes_assoc: None,
                    group_row_struct: None,
                    params_struct: (!args.is_empty()).then_some((params_name, args)),
                    primary_sql,
                    secondary_sql: None,
                    extra_sqls: Vec::new(),
                    destroy_steps: Vec::new(),
                    scalar_field: None,
                    aggregate_ty: None,
                });
            }
            ModelQueryKind::Find { .. } => {
                let (select_list, from_join, expected_cols, row_ty) = build_select_and_from(
                    &model.table, &model.name, &fields, eager_assoc.as_ref(), eager_fk, false,
                );
                let qual_pk = if eager_assoc.is_some() {
                    format!("{}.{pk_col}", model.table)
                } else {
                    pk_col.to_string()
                };
                let sql = format!("SELECT {select_list} FROM {from_join} WHERE {qual_pk} = :id");
                let args = vec![ModelParamSpec { name: "id".to_string(), ty: pk_ty, optional: false }];
                let primary_sql = make_synth(&format!("SQL_{upper}"), &mq.fn_name, false, sql, format!("Option<{row_ty}>"), expected_cols);
                plans.push(ModelQueryPlan {
                    spec: mq.clone(),
                    pk_col: pk_col.to_string(),
                    fields,
                    eager_assoc,
                    includes_assoc: None,
                    group_row_struct: None,
                    params_struct: Some((params_name, args)),
                    primary_sql,
                    secondary_sql: None,
                    extra_sqls: Vec::new(),
                    destroy_steps: Vec::new(),
                    scalar_field: None,
                    aggregate_ty: None,
                });
            }
            ModelQueryKind::List { filters, joins, distinct, order, has_limit, has_offset, .. } => {
                let (join_sql, alias_map) = build_join_clause(model, pk_col, joins, &model_map, ir);
                let qualify_own = eager_assoc.is_some() || !joins.is_empty();
                let (select_list, from_join, expected_cols, row_ty) = build_select_and_from(
                    &model.table, &model.name, &fields, eager_assoc.as_ref(), eager_fk, qualify_own,
                );
                let qual = qualify_own.then_some(model.table.as_str());
                let distinct_kw = if *distinct { "DISTINCT " } else { "" };
                let primary_sql = make_synth_dialects(&format!("SQL_{upper}"), &mq.fn_name, false, |d| {
                    let mut sql = format!("SELECT {distinct_kw}{select_list} FROM {from_join}{join_sql}");
                    append_where_dialect(&mut sql, qual, filters, &alias_map, d);
                    append_order(&mut sql, qual, order);
                    if *has_limit { sql.push_str(" LIMIT :limit"); }
                    if *has_offset { sql.push_str(" OFFSET :offset"); }
                    sql
                }, format!("Vec<{row_ty}>"), expected_cols);
                let args = dedup_filter_args(filters, *has_limit, *has_offset, None);
                plans.push(ModelQueryPlan {
                    spec: mq.clone(),
                    pk_col: pk_col.to_string(),
                    fields,
                    eager_assoc,
                    includes_assoc: None,
                    group_row_struct: None,
                    params_struct: (!args.is_empty()).then_some((params_name, args)),
                    primary_sql,
                    secondary_sql: None,
                    extra_sqls: Vec::new(),
                    destroy_steps: Vec::new(),
                    scalar_field: None,
                    aggregate_ty: None,
                });
            }
            ModelQueryKind::Paginate { filters, order, .. } => {
                let (select_list, from_join, expected_cols, row_ty) = build_select_and_from(
                    &model.table, &model.name, &fields, eager_assoc.as_ref(), eager_fk, false,
                );
                let qual = eager_assoc.is_some().then_some(model.table.as_str());
                let empty_alias = BTreeMap::new();
                let secondary_sql = make_synth_dialects(&format!("SQL_{upper}_COUNT"), &format!("{}_count", mq.fn_name), false, |d| {
                    let mut count_sql = format!("SELECT COUNT(*) FROM {}", model.table);
                    append_where_dialect(&mut count_sql, None, filters, &empty_alias, d);
                    count_sql
                }, "i64".to_string(), Vec::new());
                let primary_sql = make_synth_dialects(&format!("SQL_{upper}"), &mq.fn_name, false, |d| {
                    let mut page_sql = format!("SELECT {select_list} FROM {from_join}");
                    append_where_dialect(&mut page_sql, qual, filters, &empty_alias, d);
                    append_order(&mut page_sql, qual, order);
                    page_sql.push_str(" LIMIT :limit OFFSET :offset");
                    page_sql
                }, format!("Page<{row_ty}>"), expected_cols);
                let args = dedup_filter_args(filters, false, false, None);
                plans.push(ModelQueryPlan {
                    spec: mq.clone(),
                    pk_col: pk_col.to_string(),
                    fields,
                    eager_assoc,
                    includes_assoc: None,
                    group_row_struct: None,
                    params_struct: (!args.is_empty()).then_some((params_name, args)),
                    primary_sql,
                    secondary_sql: Some(secondary_sql),
                    extra_sqls: Vec::new(),
                    destroy_steps: Vec::new(),
                    scalar_field: None,
                    aggregate_ty: None,
                });
            }
            ModelQueryKind::Includes { assoc, filters, order, has_limit, has_offset } => {
                let Some(a) = model.find_assoc(assoc) else { continue; };
                let Some(tm) = model_map.get(a.target_model.as_str()) else { continue; };
                let Some(tt) = model_table(tm, ir.schema.as_ref()) else { continue; };
                let tfields = table_to_record_fields(tt);
                let parent_cols: Vec<String> = fields.iter().map(|f| f.name.clone()).collect();
                let child_cols: Vec<String> = tfields.iter().map(|f| f.name.clone()).collect();
                let empty_alias = BTreeMap::new();
                let parent_cols_str = parent_cols.join(", ");
                let primary_sql = make_synth_dialects(&format!("SQL_{upper}"), &mq.fn_name, false, |d| {
                    let mut parent_sql = format!("SELECT {parent_cols_str} FROM {}", model.table);
                    append_where_dialect(&mut parent_sql, None, filters, &empty_alias, d);
                    append_order(&mut parent_sql, None, order);
                    if *has_limit { parent_sql.push_str(" LIMIT :limit"); }
                    if *has_offset { parent_sql.push_str(" OFFSET :offset"); }
                    parent_sql
                }, format!("Vec<{}With{}>", model.name, to_pascal(&a.name)), parent_cols);
                let (target_pk, _) = model_primary_key(tt);
                let probe_col = match a.kind {
                    AssocKind::HasMany | AssocKind::HasOne => a.foreign_key.as_str(),
                    AssocKind::BelongsTo => target_pk,
                };
                let probe_sql = format!("SELECT {} FROM {} WHERE {probe_col} IN (:fk_0)", child_cols.join(", "), tt.name);
                let args = dedup_filter_args(filters, *has_limit, *has_offset, None);
                let secondary_sql = make_synth(&format!("SQL_{upper}_ASSOC_PROBE"), &format!("{}_assoc_probe", mq.fn_name), false, probe_sql, format!("Vec<{}>", a.target_model), child_cols);
                plans.push(ModelQueryPlan {
                    spec: mq.clone(),
                    pk_col: pk_col.to_string(),
                    fields,
                    eager_assoc: None,
                    includes_assoc: Some((a.kind, a.name.clone(), a.target_model.clone(), tt.name.clone(), a.foreign_key.clone(), tfields)),
                    group_row_struct: None,
                    params_struct: (!args.is_empty()).then_some((params_name, args)),
                    primary_sql,
                    secondary_sql: Some(secondary_sql),
                    extra_sqls: Vec::new(),
                    destroy_steps: Vec::new(),
                    scalar_field: None,
                    aggregate_ty: None,
                });
            }
            ModelQueryKind::GroupHaving { filters, group_by, having_op, having_param, order, has_limit } => {
                let cnt = group_counts.entry(model.name.as_str()).or_insert(0);
                let row_struct_name = if *cnt == 0 {
                    format!("{}GroupRow", model.name)
                } else {
                    format!("{}Row", to_pascal(&mq.fn_name))
                };
                *cnt += 1;
                let mut row_fields = Vec::new();
                for gcol in group_by {
                    if let Some(f) = fields.iter().find(|f| f.name == *gcol) {
                        row_fields.push(f.clone());
                    }
                }
                row_fields.push(RecordFieldSpec { name: "aggregate_count".to_string(), ty: ScalarType::I64, optional: false, line: mq.line });
                let empty_alias = BTreeMap::new();
                let exp: Vec<String> = row_fields.iter().map(|f| f.name.clone()).collect();
                let primary_sql = make_synth_dialects(&format!("SQL_{upper}"), &mq.fn_name, false, |d| {
                    let mut sql = format!("SELECT {}, COUNT(*) AS aggregate_count FROM {}", group_by.join(", "), model.table);
                    append_where_dialect(&mut sql, None, filters, &empty_alias, d);
                    let _ = write!(sql, " GROUP BY {} HAVING COUNT(*) {} :{having_param}", group_by.join(", "), having_op.as_sql());
                    append_order(&mut sql, None, order);
                    if *has_limit { sql.push_str(" LIMIT :limit"); }
                    sql
                }, format!("Vec<{row_struct_name}>"), exp);
                let args = dedup_filter_args(filters, *has_limit, false, Some(having_param.as_str()));
                plans.push(ModelQueryPlan {
                    spec: mq.clone(),
                    pk_col: pk_col.to_string(),
                    fields,
                    eager_assoc: None,
                    includes_assoc: None,
                    group_row_struct: Some((row_struct_name, row_fields)),
                    params_struct: Some((params_name, args)),
                    primary_sql,
                    secondary_sql: None,
                    extra_sqls: Vec::new(),
                    destroy_steps: Vec::new(),
                    scalar_field: None,
                    aggregate_ty: None,
                });
            }
            _ => {
                if let Some(plan) = synthesize_extended_query(mq, model, pk_col, pk_ty, fields, &upper, &params_name, &model_map, ir) {
                    plans.push(plan);
                }
            }
        }
    }
    plans
}

/// Emit canonical SQL constants, parameter structs, and group row structs for all synthesized model queries.
pub(crate) fn emit_model_query_defs(plans: &[ModelQueryPlan], out: &mut String) {
    for p in plans {
        if let Some((ref row_name, ref row_fields)) = p.group_row_struct {
            let has_f64 = row_fields.iter().any(|f| f.ty == ScalarType::F64);
            let derive = if has_f64 {
                "#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]"
            } else {
                "#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]"
            };
            let _ = writeln!(out, "{derive}");
            let _ = writeln!(out, "pub struct {row_name} {{");
            for f in row_fields {
                let _ = writeln!(out, "    pub {}: {},", f.name, f.rust_type());
            }
            let _ = writeln!(out, "}}");
            let _ = writeln!(out);
        }
        let _ = writeln!(out, "pub const {}: &str = {};", p.primary_sql.const_name, rust_str_lit(&p.primary_sql.sql));
        if let Some(ref sec) = p.secondary_sql {
            let _ = writeln!(out, "pub const {}: &str = {};", sec.const_name, rust_str_lit(&sec.sql));
        }
        for ex in &p.extra_sqls {
            let _ = writeln!(out, "pub const {}: &str = {};", ex.const_name, rust_str_lit(&ex.sql));
        }
        if let Some((ref pname, ref args)) = p.params_struct {
            let has_f64 = args.iter().any(|a| a.ty == ScalarType::F64);
            let derive = if has_f64 {
                "#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]"
            } else {
                "#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]"
            };
            let _ = writeln!(out, "{derive}");
            let _ = writeln!(out, "pub struct {pname} {{");
            for a in args {
                let _ = writeln!(out, "    pub {}: {},", a.name, a.rust_type());
            }
            let _ = writeln!(out, "}}");
        }
        let _ = writeln!(out);
    }
}

pub(crate) fn make_synth(
    const_name: &str,
    query_name: &str,
    kind_is_execute: bool,
    sql: String,
    return_type: String,
    expected_columns: Vec<String>,
) -> SynthesizedSql {
    make_synth_dialects(const_name, query_name, kind_is_execute, |_| sql.clone(), return_type, expected_columns)
}

pub(crate) fn make_synth_dialects(
    const_name: &str,
    query_name: &str,
    kind_is_execute: bool,
    build: impl Fn(SqlDialect) -> String,
    return_type: String,
    expected_columns: Vec<String>,
) -> SynthesizedSql {
    let sql = build(SqlDialect::Canon);
    let sq_named = build(SqlDialect::Sqlite);
    let my_named = build(SqlDialect::Mysql);
    let pg_named = build(SqlDialect::Postgres);
    let placeholders = extract_sql_placeholders(&sql);
    let (sqlite_sql, sqlite_order) = rewrite_placeholders_to_sqlite_positional(&sq_named);
    let (mysql_sql, mysql_order) = rewrite_placeholders_to_qmark(&my_named);
    let (pg_sql, pg_order) = rewrite_placeholders_to_pg_dollar(&pg_named);
    SynthesizedSql {
        const_name: const_name.to_string(),
        query_name: query_name.to_string(),
        kind_is_execute,
        sql,
        sqlite_sql,
        sqlite_order,
        mysql_sql,
        mysql_order,
        pg_sql,
        pg_order,
        placeholders,
        return_type,
        expected_columns,
    }
}

pub(crate) fn build_join_clause(
    owner: &ModelSpec,
    owner_pk: &str,
    joins: &[JoinClause],
    model_map: &BTreeMap<&str, &ModelSpec>,
    ir: &SqlIr,
) -> (String, BTreeMap<String, String>) {
    let mut out = String::new();
    let mut alias_map = BTreeMap::new();
    for j in joins {
        let Some(a) = owner.find_assoc(&j.assoc) else { continue; };
        let (target_table, target_pk) = if let Some(ref tbl) = a.table_override {
            let is_vt = ir.schema.as_ref().is_some_and(|s| s.virtual_tables.iter().any(|v| v.name == *tbl));
            let pk = if is_vt { "rowid" } else { ir.schema.as_ref().and_then(|s| s.tables.iter().find(|t| t.name == *tbl)).map(|t| model_primary_key(t).0).unwrap_or("id") };
            (tbl.clone(), pk)
        } else if let Some(tm) = model_map.get(a.target_model.as_str()) {
            let pk = model_table(tm, ir.schema.as_ref()).map(|t| model_primary_key(t).0).unwrap_or("id");
            (tm.table.clone(), pk)
        } else {
            continue;
        };
        let kw = match j.kind { JoinKind::Inner => "INNER JOIN", JoinKind::Left => "LEFT JOIN" };
        match a.kind {
            AssocKind::BelongsTo => {
                let _ = write!(out, " {kw} {target_table} ON {target_table}.{target_pk} = {}.{}", owner.table, a.foreign_key);
            }
            AssocKind::HasMany | AssocKind::HasOne => {
                let _ = write!(out, " {kw} {target_table} ON {target_table}.{} = {}.{owner_pk}", a.foreign_key, owner.table);
                if let Some(ref poly) = a.polymorphic_as {
                    let escaped = owner.name.replace('\'', "''");
                    let _ = write!(out, " AND {target_table}.{poly}_type = '{escaped}'");
                }
            }
        }
        alias_map.insert(j.assoc.clone(), target_table.clone());
        alias_map.insert(target_table.clone(), target_table);
    }
    (out, alias_map)
}

fn build_select_and_from(
    table: &str,
    model_name: &str,
    fields: &[RecordFieldSpec],
    eager_assoc: Option<&(String, String, String, Vec<RecordFieldSpec>)>,
    eager_fk: Option<&str>,
    qualify_own: bool,
) -> (String, String, Vec<String>, String) {
    if let (Some((assoc_name, _target_model, target_table, target_fields)), Some(fk)) = (eager_assoc, eager_fk) {
        let mut cols = Vec::with_capacity(fields.len() + target_fields.len());
        let mut exp = Vec::with_capacity(fields.len() + target_fields.len());
        for f in fields {
            cols.push(format!("{table}.{} AS {}", f.name, f.name));
            exp.push(f.name.clone());
        }
        for tf in target_fields {
            let alias = format!("{assoc_name}__{}", tf.name);
            cols.push(format!("{assoc_name}.{} AS {alias}", tf.name));
            exp.push(alias);
        }
        let from = format!("{table} INNER JOIN {target_table} AS {assoc_name} ON {assoc_name}.id = {table}.{fk}");
        let row_ty = format!("{model_name}With{}", to_pascal(assoc_name));
        (cols.join(", "), from, exp, row_ty)
    } else if qualify_own {
        let cols: Vec<String> = fields.iter().map(|f| format!("{table}.{}", f.name)).collect();
        let exp: Vec<String> = fields.iter().map(|f| f.name.clone()).collect();
        (cols.join(", "), table.to_string(), exp, model_name.to_string())
    } else {
        let cols: Vec<String> = fields.iter().map(|f| f.name.clone()).collect();
        (cols.join(", "), table.to_string(), cols, model_name.to_string())
    }
}

pub(crate) fn append_where_dialect(
    sql: &mut String,
    qual: Option<&str>,
    filters: &[WhereFilter],
    alias_map: &BTreeMap<String, String>,
    dialect: SqlDialect,
) {
    if filters.is_empty() { return; }
    sql.push_str(" WHERE ");
    for (i, f) in filters.iter().enumerate() {
        if i > 0 { sql.push_str(" AND "); }
        let col_expr = match f.table_alias.as_deref() {
            Some(alias) => {
                let resolved = alias_map.get(alias).map(String::as_str).unwrap_or(alias);
                format!("{resolved}.{}", f.column)
            }
            None => match qual { Some(t) => format!("{t}.{}", f.column), None => f.column.clone() },
        };
        match f.op {
            FilterOp::InIds => match dialect {
                SqlDialect::Canon => {
                    let kw = if f.negated { "NOT IN" } else { "IN" };
                    let _ = write!(sql, "{col_expr} {kw} (:{})", f.param_name);
                }
                SqlDialect::Sqlite => {
                    let kw = if f.negated { "NOT IN" } else { "IN" };
                    let _ = write!(sql, "{col_expr} {kw} (SELECT value FROM json_each('[' || :{} || ']') WHERE value IS NOT NULL)", f.param_name);
                }
                SqlDialect::Mysql => {
                    if f.negated {
                        let _ = write!(sql, "NOT (FIND_IN_SET(CAST({col_expr} AS CHAR), :{}) > 0)", f.param_name);
                    } else {
                        let _ = write!(sql, "FIND_IN_SET(CAST({col_expr} AS CHAR), :{}) > 0", f.param_name);
                    }
                }
                SqlDialect::Postgres => {
                    let inner = format!("({col_expr} = ANY(COALESCE(string_to_array(NULLIF(:{}, ''), ',')::bigint[], ARRAY[]::bigint[])))", f.param_name);
                    if f.negated { let _ = write!(sql, "NOT {inner}"); } else { sql.push_str(&inner); }
                }
            },
            FilterOp::IsNull | FilterOp::IsNotNull => {
                let eff = if f.negated { f.op.negated() } else { f.op };
                let _ = write!(sql, "{col_expr} {}", eff.as_sql());
            }
            _ => {
                let eff = if f.negated { f.op.negated() } else { f.op };
                let _ = write!(sql, "{col_expr} {} :{}", eff.as_sql(), f.param_name);
            }
        }
    }
}

pub(crate) fn append_order(sql: &mut String, qual: Option<&str>, order: &[OrderClause]) {
    if order.is_empty() { return; }
    sql.push_str(" ORDER BY ");
    for (i, o) in order.iter().enumerate() {
        if i > 0 { sql.push_str(", "); }
        let dir = if o.desc { "DESC" } else { "ASC" };
        if let Some(t) = qual {
            let _ = write!(sql, "{t}.{} {dir}", o.column);
        } else {
            let _ = write!(sql, "{} {dir}", o.column);
        }
    }
}

pub(crate) fn dedup_filter_args(
    filters: &[WhereFilter],
    has_limit: bool,
    has_offset: bool,
    having_param: Option<&str>,
) -> Vec<ModelParamSpec> {
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    for f in filters {
        if f.op.is_unary() { continue; }
        let ty = if f.op == FilterOp::InIds { ScalarType::String } else { f.ty };
        if seen.insert(f.param_name.clone()) {
            out.push(ModelParamSpec { name: f.param_name.clone(), ty, optional: false });
        }
    }
    if let Some(hp) = having_param {
        if seen.insert(hp.to_string()) {
            out.push(ModelParamSpec { name: hp.to_string(), ty: ScalarType::I64, optional: false });
        }
    }
    if has_limit && seen.insert("limit".to_string()) {
        out.push(ModelParamSpec { name: "limit".to_string(), ty: ScalarType::I64, optional: false });
    }
    if has_offset && seen.insert("offset".to_string()) {
        out.push(ModelParamSpec { name: "offset".to_string(), ty: ScalarType::I64, optional: false });
    }
    out
}
