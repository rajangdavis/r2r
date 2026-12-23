/// Emitted model extensions: STI predicates, enum helpers, and escaped row structs.
use crate::emit_stream::{fields_have_string, ref_field_rust_type};
use crate::ir::RecordFieldSpec;
use crate::emit_model_sql::{append_order, append_where_dialect, SqlDialect};
use crate::model::{ModelSpec, OrderClause, WhereFilter};
use std::collections::BTreeMap;
use crate::model_ext::{parse_expr_param_spec, rust_field_ident, EnumValue};
use r2r_core::types::ScalarType;
use std::fmt::Write as _;

/// Emit `pub struct <Name>Ref<'a>` with Rust-keyword column names escaped.
pub(crate) fn emit_model_ref_struct(model: &ModelSpec, fields: &[RecordFieldSpec], out: &mut String) {
    let name = model.rust_name();
    let has_f64 = fields.iter().any(|f| f.ty == ScalarType::F64);
    let redact = crate::emit_model::model_fields_need_redaction(model, fields);
    let derive = match (redact, has_f64) {
        (false, true) => "#[derive(Debug, Clone, Copy, PartialEq)]",
        (false, false) => "#[derive(Debug, Clone, Copy, PartialEq, Eq)]",
        (true, true) => "#[derive(Clone, Copy, PartialEq)]",
        (true, false) => "#[derive(Clone, Copy, PartialEq, Eq)]",
    };
    let _ = writeln!(out, "{derive}");
    let _ = writeln!(out, "pub struct {name}Ref<'a> {{");
    for f in fields {
        let _ = writeln!(out, "    pub {}: {},", rust_field_ident(&f.name), ref_field_rust_type(f));
    }
    if !fields_have_string(fields) {
        let _ = writeln!(out, "    pub _marker: std::marker::PhantomData<&'a ()>,");
    }
    let _ = writeln!(out, "}}");
    let _ = writeln!(out);
    if redact {
        let _ = writeln!(out, "impl std::fmt::Debug for {name}Ref<'_> {{");
        let _ = writeln!(out, "    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {{");
        let _ = writeln!(out, "        f.debug_struct(\"{name}Ref\")");
        for f in fields {
            let ident = rust_field_ident(&f.name);
            if crate::emit_model::field_is_redacted(Some(model), &f.name) {
                let _ = writeln!(out, "            .field(\"{}\", &\"[REDACTED]\")", f.name);
            } else {
                let _ = writeln!(out, "            .field(\"{}\", &self.{ident})", f.name);
            }
        }
        let _ = writeln!(out, "            .finish()");
        let _ = writeln!(out, "    }}");
        let _ = writeln!(out, "}}");
        let _ = writeln!(out);
    }
}

/// Emit enum predicates and the STI `is_a` helper for one model.
pub(crate) fn emit_model_extras(model: &ModelSpec, fields: &[RecordFieldSpec], has_children: bool, out: &mut String) {
    let emit_is_a = has_children || model.inherits_from.is_some();
    if model.enums.is_empty() && !emit_is_a {
        return;
    }
    let _ = writeln!(out, "impl {} {{", model.rust_name());
    for spec in &model.enums {
        let column = rust_field_ident(&spec.column);
        let nullable = fields.iter().find(|f| f.name == spec.column).is_some_and(|f| f.optional);
        let scalar = if spec.variants.iter().any(|v| matches!(v.value, EnumValue::Str(_))) {
            "&str"
        } else {
            "i64"
        };
        let _ = writeln!(out, "    pub fn {}_value(&self) -> {scalar} {{", spec.name);
        let val_expr = match (scalar, nullable) {
            ("&str", true) => format!("self.{column}.as_deref().unwrap_or(\"\")"),
            ("&str", false) => format!("&self.{column}"),
            (_, true) => format!("self.{column}.unwrap_or(0)"),
            (_, false) => format!("self.{column}"),
        };
        let _ = writeln!(out, "        {val_expr}");
        let _ = writeln!(out, "    }}");
        for variant in &spec.variants {
            let fn_name = spec.predicate_fn_name(&variant.name);
            let _ = writeln!(out, "    pub fn {fn_name}(&self) -> bool {{");
            let cmp = match (scalar, nullable) {
                ("&str", true) => format!("self.{column}.as_deref() == Some({})", spec.value_expr(variant)),
                (_, true) => format!("self.{column} == Some({})", spec.value_expr(variant)),
                _ => format!("self.{column} == {}", spec.value_expr(variant)),
            };
            let _ = writeln!(out, "        {cmp}");
            let _ = writeln!(out, "    }}");
        }
    }
    if emit_is_a {
        let _ = writeln!(out, "    pub fn is_a(&self, type_name: &str) -> bool {{");
        let _ = writeln!(out, "        self.r#type == type_name");
        let _ = writeln!(out, "    }}");
    }
    let _ = writeln!(out, "}}");
    let _ = writeln!(out);
}

/// Build the typed parameter list for one query's filters, limits, and having clause.
pub(crate) fn dedup_filter_args(
    filters: &[crate::model::WhereFilter],
    has_limit: bool,
    has_offset: bool,
    having_param: Option<&str>,
) -> Vec<crate::emit_model_sql::ModelParamSpec> {
    let mut seen = std::collections::BTreeSet::new();
    let mut out = Vec::new();
    for f in filters {
        if f.op == crate::model::FilterOp::Expr {
            for arg in parse_expr_param_spec(&f.param_name) {
                if seen.insert(arg.name.clone()) {
                    out.push(crate::emit_model_sql::ModelParamSpec { name: arg.name, ty: arg.ty, optional: false, encrypt: None });
                }
            }
            continue;
        }
        if f.op.binds_no_param() {
            continue;
        }
        let ty = if f.op == crate::model::FilterOp::InIds { ScalarType::String } else { f.ty };
        if seen.insert(f.param_name.clone()) {
            out.push(crate::emit_model_sql::ModelParamSpec { name: f.param_name.clone(), ty, optional: false, encrypt: None });
        }
    }
    if let Some(hp) = having_param {
        if seen.insert(hp.to_string()) {
            out.push(crate::emit_model_sql::ModelParamSpec { name: hp.to_string(), ty: ScalarType::I64, optional: false, encrypt: None });
        }
    }
    if has_limit && seen.insert("limit".to_string()) {
        out.push(crate::emit_model_sql::ModelParamSpec { name: "limit".to_string(), ty: ScalarType::I64, optional: false, encrypt: None });
    }
    if has_offset && seen.insert("offset".to_string()) {
        out.push(crate::emit_model_sql::ModelParamSpec { name: "offset".to_string(), ty: ScalarType::I64, optional: false, encrypt: None });
    }
    out
}

/// Render the inline SQL literal carried by a `LiteralEq` filter (no bind parameter).
pub(crate) fn literal_token(filter: &crate::model::WhereFilter, postgres: bool) -> String {
    match filter.ty {
        ScalarType::String => format!("'{}'", filter.param_name.replace('\'', "''")),
        ScalarType::Bool => {
            let truthy = matches!(filter.param_name.as_str(), "true" | "1");
            match (postgres, truthy) {
                (true, true) => "TRUE".to_string(),
                (true, false) => "FALSE".to_string(),
                (false, true) => "1".to_string(),
                (false, false) => "0".to_string(),
            }
        }
        _ => filter.param_name.trim().to_string(),
    }
}

/// Emit JOIN clauses (including two-hop `through:` associations) and their alias map.
pub(crate) fn build_join_clause(
    owner: &ModelSpec,
    owner_pk: &str,
    joins: &[crate::model::JoinClause],
    model_map: &std::collections::BTreeMap<&str, &ModelSpec>,
    ir: &crate::ir::SqlIr,
) -> (String, std::collections::BTreeMap<String, String>) {
    use crate::model::{model_primary_key, model_table, AssocKind, JoinKind};
    let mut out = String::new();
    let mut alias_map = std::collections::BTreeMap::new();
    for j in joins {
        let Some(a) = owner.find_assoc(&j.assoc) else { continue; };
        let kw = match j.kind {
            JoinKind::Inner => "INNER JOIN",
            JoinKind::Left => "LEFT JOIN",
        };
        if let Some(mid_name) = a.through.as_deref() {
            let Some(mid) = owner.find_assoc(mid_name) else { continue; };
            let Some(mid_model) = model_map.get(mid.target_model.as_str()).copied() else { continue; };
            let Some(target) = model_map.get(a.target_model.as_str()).copied() else { continue; };
            let mid_pk = model_table(mid_model, ir.schema.as_ref()).map(|t| model_primary_key(t).0).unwrap_or("id");
            let target_pk = model_table(target, ir.schema.as_ref()).map(|t| model_primary_key(t).0).unwrap_or("id");
            let mid_to_target = mid_model.associations.iter().find(|ma| ma.target_model == a.target_model);
            match mid.kind {
                AssocKind::BelongsTo => {
                    let _ = write!(out, " {kw} {} ON {}.{mid_pk} = {}.{}", mid_model.table, mid_model.table, owner.table, mid.foreign_key);
                }
                AssocKind::HasMany | AssocKind::HasOne => {
                    let _ = write!(out, " {kw} {} ON {}.{} = {}.{owner_pk}", mid_model.table, mid_model.table, mid.foreign_key, owner.table);
                    if let Some(ref poly) = mid.polymorphic_as {
                        let escaped = owner.sti_type_name().replace('\'', "''");
                        let _ = write!(out, " AND {}.{poly}_type = '{escaped}'", mid_model.table);
                    }
                }
            }
            match mid_to_target {
                Some(ma) if ma.kind == AssocKind::BelongsTo => {
                    let _ = write!(out, " {kw} {} ON {}.{target_pk} = {}.{}", target.table, target.table, mid_model.table, ma.foreign_key);
                }
                Some(ma) => {
                    let _ = write!(out, " {kw} {} ON {}.{} = {}.{mid_pk}", target.table, target.table, ma.foreign_key, mid_model.table);
                }
                None => {
                    let _ = write!(out, " {kw} {} ON {}.{target_pk} = {}.{}", target.table, target.table, mid_model.table, a.foreign_key);
                }
            }
            alias_map.insert(mid_name.to_string(), mid_model.table.clone());
            alias_map.insert(j.assoc.clone(), target.table.clone());
            alias_map.insert(target.table.clone(), target.table.clone());
            continue;
        }
        let (target_table, target_pk) = if let Some(ref tbl) = a.table_override {
            let is_vt = ir.schema.as_ref().is_some_and(|s| s.virtual_tables.iter().any(|v| v.name == *tbl));
            let pk = if is_vt {
                "rowid"
            } else {
                ir.schema.as_ref().and_then(|s| s.tables.iter().find(|t| t.name == *tbl))
                    .map(|t| model_primary_key(t).0)
                    .unwrap_or("id")
            };
            (tbl.clone(), pk)
        } else if let Some(tm) = model_map.get(a.target_model.as_str()) {
            let pk = model_table(tm, ir.schema.as_ref()).map(|t| model_primary_key(t).0).unwrap_or("id");
            (tm.table.clone(), pk)
        } else {
            continue;
        };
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

/// The `has_secure_password` digest column of a model, when it declares one.
pub fn password_digest_column(model: &ModelSpec) -> Option<&str> {
    model.password.as_ref().map(|p| p.column.as_str())
}

/// True when the model declares at least one lifecycle callback.
pub fn has_model_callbacks(model: &ModelSpec) -> bool {
    !model.callbacks.is_empty()
}

/// Callbacks that fill columns inside the write transaction, before the insert.
pub fn before_create_callbacks(model: &ModelSpec) -> Vec<&crate::model_ext::CallbackSpec> {
    model.callbacks.iter().filter(|c| c.kind == crate::model_ext::CallbackKind::BeforeCreate).collect()
}

/// Callbacks that run after the write transaction commits.
pub fn post_commit_callbacks(model: &ModelSpec) -> Vec<&crate::model_ext::CallbackSpec> {
    model.callbacks.iter().filter(|c| c.kind.is_post_commit()).collect()
}

/// Look up a model method by name and receiver kind.
pub fn find_model_method<'a>(model: &'a ModelSpec, name: &str, is_class: bool) -> Option<&'a crate::model_ext::ModelMethodSpec> {
    model.methods.iter().find(|m| m.name == name && m.is_class == is_class)
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn build_mysql_straight_join_select(
    select_list: &str,
    table: &str,
    eager_assoc: Option<&(String, String, String, Vec<RecordFieldSpec>)>,
    eager_fk: Option<&str>,
    filters: &[WhereFilter],
    order: &[OrderClause],
    has_offset: bool,
) -> Option<String> {
    let (Some((assoc_name, _, target_table, _)), Some(fk)) = (eager_assoc, eager_fk) else {
        return None;
    };
    let empty_alias = BTreeMap::new();
    let mut sql = format!(
        "SELECT {select_list} FROM {table} STRAIGHT_JOIN {target_table} AS {assoc_name} ON {assoc_name}.id = {table}.{fk}"
    );
    append_where_dialect(&mut sql, Some(table), filters, &empty_alias, SqlDialect::Mysql);
    append_order(&mut sql, Some(table), order);
    sql.push_str(if has_offset { " LIMIT :limit OFFSET :offset" } else { " LIMIT :limit" });
    Some(sql)
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn build_deferred_eager_select(
    select_list: &str,
    table: &str,
    pk_col: &str,
    eager_assoc: Option<&(String, String, String, Vec<RecordFieldSpec>)>,
    eager_fk: Option<&str>,
    filters: &[WhereFilter],
    order: &[OrderClause],
    has_offset: bool,
    dialect: SqlDialect,
) -> Option<String> {
    if dialect == SqlDialect::Mysql && !has_offset {
        return build_mysql_straight_join_select(
            select_list, table, eager_assoc, eager_fk, filters, order, false,
        );
    }
    let (Some((assoc_name, _, target_table, _)), Some(fk)) = (eager_assoc, eager_fk) else {
        return None;
    };
    let empty_alias = BTreeMap::new();
    let mut sql = format!("SELECT {select_list} FROM (SELECT {pk_col} FROM {table}");
    append_where_dialect(&mut sql, None, filters, &empty_alias, dialect);
    append_order(&mut sql, None, order);
    sql.push_str(if has_offset { " LIMIT :limit OFFSET :offset" } else { " LIMIT :limit" });
    let _ = write!(
        sql,
        ") AS _r2r_page INNER JOIN {table} ON {table}.{pk_col} = _r2r_page.{pk_col} INNER JOIN {target_table} AS {assoc_name} ON {assoc_name}.id = {table}.{fk}"
    );
    append_order(&mut sql, Some(table), order);
    Some(sql)
}
