use crate::ir::SqlIr;
use crate::model::{
    model_primary_key, model_table, AggregateFn, AssocKind, AssociationSpec, DependentAction,
    DestroyStep, FilterOp, InsertFromExpr, JoinClause, ModelQueryKind, ModelSpec, SerializerSpec,
    WhereFilter,
};
use crate::model_r2::IncludeNode;
use crate::schema::{TableSpec, VirtualTableSpec};
use r2r_core::diagnostic::{CompileError, Diagnostic, Span};
use std::collections::{BTreeMap, BTreeSet};

fn diag_line(path: &str, line: usize, code: &str, msg: impl Into<String>) -> Diagnostic {
    let l = line.max(1);
    Diagnostic::at(path, Span { line: l, col: 1, end_line: l, end_col: 1 }, code, msg)
}

/// Validate all `models`, `serializers`, and `model_queries` against each other and `ir.schema`.
pub fn validate_models_and_serializers(path: &str, ir: &SqlIr) -> Result<(), CompileError> {
    let mut diags = Vec::new();
    let record_names: BTreeSet<&str> = ir.records.iter().map(|r| r.name.as_str()).collect();
    let table_map: BTreeMap<&str, &TableSpec> = ir
        .schema
        .as_ref()
        .map(|s| s.tables.iter().map(|t| (t.name.as_str(), t)).collect())
        .unwrap_or_default();
    let vtab_map: BTreeMap<&str, &VirtualTableSpec> = ir
        .schema
        .as_ref()
        .map(|s| s.virtual_tables.iter().map(|v| (v.name.as_str(), v)).collect())
        .unwrap_or_default();

    let mut model_map: BTreeMap<&str, &ModelSpec> = BTreeMap::new();
    for m in &ir.models {
        if record_names.contains(m.name.as_str()) {
            diags.push(diag_line(path, m.line, "E-MODEL-DUP", format!("model `{}` collides with record `{}`", m.name, m.name)));
        }
        if model_map.insert(m.name.as_str(), m).is_some() {
            diags.push(diag_line(path, m.line, "E-MODEL-DUP", format!("duplicate model `{}`", m.name)));
        }
        if ir.schema.is_some() && m.inherits_from.is_none() && !table_map.contains_key(m.table.as_str()) {
            diags.push(diag_line(path, m.line, "E-MODEL-TABLE", format!("model `{}` references unknown table `{}`", m.name, m.table)));
        }
    }

    validate_models(path, ir, &model_map, &table_map, &vtab_map, &mut diags);
    validate_serializers(path, ir, &model_map, &table_map, &mut diags);
    validate_model_queries(path, ir, &model_map, &table_map, &vtab_map, &mut diags);
    crate::model_validate_ext::validate_model_behavior(path, ir, &table_map, &mut diags);
    crate::password_policy::validate_password_columns(path, ir, &mut diags);

    if diags.is_empty() {
        Ok(())
    } else {
        Err(CompileError::from_diagnostics(diags))
    }
}

fn validate_models(
    path: &str,
    ir: &SqlIr,
    model_map: &BTreeMap<&str, &ModelSpec>,
    table_map: &BTreeMap<&str, &TableSpec>,
    vtab_map: &BTreeMap<&str, &VirtualTableSpec>,
    diags: &mut Vec<Diagnostic>,
) {
    for m in &ir.models {
        let own_cols: BTreeSet<&str> = table_map
            .get(m.table.as_str())
            .map(|t| t.columns.iter().map(|c| c.name.as_str()).collect())
            .unwrap_or_default();
        let mut seen_assocs = BTreeSet::new();
        for a in &m.associations {
            if !seen_assocs.insert(a.name.as_str()) {
                diags.push(diag_line(path, a.line, "E-MODEL-ASSOC", format!("duplicate association `{}` on model `{}`", a.name, m.name)));
            }
            if own_cols.contains(a.name.as_str()) {
                diags.push(diag_line(path, a.line, "E-MODEL-ASSOC", format!("association `{}` on model `{}` collides with column name", a.name, m.name)));
            }
            if a.kind == AssocKind::BelongsTo && (a.dependent.is_some() || a.polymorphic_as.is_some()) {
                diags.push(diag_line(path, a.line, "E-MODEL-ASSOC", format!("belongs_to `{}` on model `{}` does not support `dependent:` or `as:`", a.name, m.name)));
            }
            if let Some(ref tbl) = a.table_override {
                if !a.target_model.is_empty() && !model_map.contains_key(a.target_model.as_str()) {
                    diags.push(diag_line(path, a.line, "E-MODEL-ASSOC", format!("association `{}` on model `{}` references unknown model `{}`", a.name, m.name, a.target_model)));
                }
                if ir.schema.is_some() {
                    if let Some(target_tbl) = table_map.get(tbl.as_str()) {
                        validate_target_table_assoc(path, m, a, target_tbl, diags);
                    } else if let Some(vt) = vtab_map.get(tbl.as_str()) {
                        let has_col = a.foreign_key == "rowid" || vt.args.iter().any(|arg| arg.trim() == a.foreign_key);
                        if !has_col {
                            diags.push(diag_line(path, a.line, "E-MODEL-ASSOC", format!("association `{}` on model `{}` references unknown column `{}` on virtual table `{tbl}`", a.name, m.name, a.foreign_key)));
                        }
                    } else {
                        diags.push(diag_line(path, a.line, "E-MODEL-ASSOC", format!("association `{}` on model `{}` references unknown table `{tbl}`", a.name, m.name)));
                    }
                }
                continue;
            }
            if a.through.is_some() {
                continue;
            }
            let Some(target) = model_map.get(a.target_model.as_str()) else {
                diags.push(diag_line(path, a.line, "E-MODEL-ASSOC", format!("association `{}` on model `{}` references unknown model `{}`", a.name, m.name, a.target_model)));
                continue;
            };
            if ir.schema.is_some() {
                match a.kind {
                    AssocKind::BelongsTo => {
                        if !own_cols.is_empty() && !own_cols.contains(a.foreign_key.as_str()) {
                            diags.push(diag_line(path, a.line, "E-MODEL-ASSOC", format!("belongs_to `{}` on model `{}` references missing foreign_key column `{}` on table `{}`", a.name, m.name, a.foreign_key, m.table)));
                        }
                    }
                    AssocKind::HasMany | AssocKind::HasOne => {
                        if let Some(target_tbl) = table_map.get(target.table.as_str()) {
                            validate_target_table_assoc(path, m, a, target_tbl, diags);
                        }
                    }
                }
            }
        }
        if let Err(msg) = build_destroy_plan(&m.name, ir) {
            diags.push(diag_line(path, m.line, "E-MODEL-ASSOC", msg));
        }
        crate::model_validation::validate_model_rules(path, ir, m, table_map, &own_cols, diags);
    }
    crate::model_validate_ext::validate_model_ext(path, ir, model_map, table_map, diags);
}

fn validate_serializers(
    path: &str,
    ir: &SqlIr,
    model_map: &BTreeMap<&str, &ModelSpec>,
    table_map: &BTreeMap<&str, &TableSpec>,
    diags: &mut Vec<Diagnostic>,
) {
    let mut ser_map: BTreeMap<&str, &SerializerSpec> = BTreeMap::new();
    for s in &ir.serializers {
        if ser_map.insert(s.name.as_str(), s).is_some() {
            diags.push(diag_line(path, s.line, "E-SERIALIZER-DUP", format!("duplicate serializer `{}`", s.name)));
        }
    }
    for s in &ir.serializers {
        let Some(m) = model_map.get(s.model.as_str()) else {
            diags.push(diag_line(path, s.line, "E-SERIALIZER-MODEL", format!("serializer `{}` references unknown model `{}`", s.name, s.model)));
            continue;
        };
        let cols: BTreeSet<&str> = table_map
            .get(m.table.as_str())
            .map(|t| t.columns.iter().map(|c| c.name.as_str()).collect())
            .unwrap_or_default();
        if !cols.is_empty() {
            for attr in &s.attributes {
                if !cols.contains(attr.as_str()) {
                    diags.push(diag_line(path, s.line, "E-SERIALIZER-ATTR", format!("serializer `{}` references unknown attribute `{attr}` on model `{}` (table `{}`)", s.name, m.name, m.table)));
                }
            }
        }
        for sa in &s.associations {
            let Some(ma) = m.find_assoc(&sa.name) else {
                diags.push(diag_line(path, sa.line, "E-SERIALIZER-ASSOC", format!("serializer `{}` references undeclared association `{}` on model `{}`", s.name, sa.name, m.name)));
                continue;
            };
            if ma.kind != sa.kind {
                diags.push(diag_line(path, sa.line, "E-SERIALIZER-ASSOC", format!("serializer `{}` association `{}` kind mismatches model `{}`", s.name, sa.name, m.name)));
            }
            let Some(target_ser) = ser_map.get(sa.serializer.as_str()) else {
                diags.push(diag_line(path, sa.line, "E-SERIALIZER-ASSOC", format!("serializer `{}` references unknown target serializer `{}`", s.name, sa.serializer)));
                continue;
            };
            if target_ser.model != ma.target_model {
                diags.push(diag_line(path, sa.line, "E-SERIALIZER-ASSOC", format!("serializer `{}` association `{}` uses `{}` (model `{}`), expected model `{}`", s.name, sa.name, target_ser.name, target_ser.model, ma.target_model)));
            }
        }
    }
}

struct QueryCheckCtx<'a> {
    path: &'a str,
    fn_name: &'a str,
    line: usize,
    model_map: &'a BTreeMap<&'a str, &'a ModelSpec>,
    table_map: &'a BTreeMap<&'a str, &'a TableSpec>,
    vtab_map: &'a BTreeMap<&'a str, &'a VirtualTableSpec>,
}

impl<'a> QueryCheckCtx<'a> {
    fn err(&self, diags: &mut Vec<Diagnostic>, msg: String) {
        diags.push(diag_line(self.path, self.line, "E-MODEL-QUERY", msg));
    }

    fn check_col(&self, table: &str, col: &str, diags: &mut Vec<Diagnostic>) {
        if let Some(tbl) = self.table_map.get(table) {
            if !tbl.columns.iter().any(|c| c.name == col) {
                self.err(diags, format!("model query `{}` references unknown column `{col}` on table `{table}`", self.fn_name));
            }
        } else if let Some(vt) = self.vtab_map.get(table) {
            if col != "rowid" && !vt.args.iter().any(|a| a.trim() == col) {
                self.err(diags, format!("model query `{}` references unknown column `{col}` on virtual table `{table}`", self.fn_name));
            }
        }
    }

    fn check_include_nodes(&self, owner: &ModelSpec, nodes: &[IncludeNode], diags: &mut Vec<Diagnostic>) {
        for node in nodes {
            match owner.find_assoc(&node.assoc) {
                None => self.err(diags, format!("model query `{}` preloads unknown association `{}` on `{}`", self.fn_name, node.assoc, owner.name)),
                Some(a) if a.target_model.is_empty() => self.err(diags, format!("model query `{}` preloads table-only association `{}` without target model", self.fn_name, node.assoc)),
                Some(a) => {
                    if !node.children.is_empty() {
                        if let Some(target) = self.model_map.get(a.target_model.as_str()) {
                            self.check_include_nodes(target, &node.children, diags);
                        } else {
                            self.err(diags, format!("model query `{}` preloads association `{}` with unknown target model `{}`", self.fn_name, node.assoc, a.target_model));
                        }
                    }
                }
            }
        }
    }

    fn check_joins(&self, owner: &ModelSpec, joins: &[JoinClause], diags: &mut Vec<Diagnostic>) -> BTreeMap<String, String> {
        let mut alias_to_table = BTreeMap::new();
        for j in joins {
            let Some(a) = owner.find_assoc(&j.assoc) else {
                self.err(diags, format!("model query `{}` joins unknown association `{}` on `{}`", self.fn_name, j.assoc, owner.name));
                continue;
            };
            if let Some(tbl) = resolve_assoc_table(a, self.model_map) {
                alias_to_table.insert(j.assoc.clone(), tbl.clone());
                alias_to_table.insert(tbl.clone(), tbl);
            }
        }
        alias_to_table
    }

    fn check_filters(
        &self,
        owner: &ModelSpec,
        filters: &[WhereFilter],
        join_tables: &BTreeMap<String, String>,
        diags: &mut Vec<Diagnostic>,
    ) {
        for f in filters {
            if f.op == FilterOp::Expr {
                continue;
            }
            if !f.op.binds_no_param() && f.param_name.is_empty() {
                self.err(diags, format!("model query `{}` filter on `{}` requires non-empty param_name", self.fn_name, f.column));
            }
            match f.table_alias.as_deref() {
                None => self.check_col(&owner.table, &f.column, diags),
                Some(alias) if alias == owner.table => self.check_col(&owner.table, &f.column, diags),
                Some(alias) => {
                    if let Some(tbl) = join_tables.get(alias) {
                        self.check_col(tbl, &f.column, diags);
                    } else {
                        self.err(diags, format!("model query `{}` filter alias `{alias}` is not in joins", self.fn_name));
                    }
                }
            }
        }
    }
}

fn validate_model_queries(
    path: &str,
    ir: &SqlIr,
    model_map: &BTreeMap<&str, &ModelSpec>,
    table_map: &BTreeMap<&str, &TableSpec>,
    vtab_map: &BTreeMap<&str, &VirtualTableSpec>,
    diags: &mut Vec<Diagnostic>,
) {
    let mut fn_names: BTreeSet<&str> = ir
        .queries
        .iter()
        .map(|q| q.name.as_str())
        .chain(ir.executes.iter().map(|e| e.name.as_str()))
        .collect();
    let empty_joins = BTreeMap::new();
    for mq in &ir.model_queries {
        if !fn_names.insert(mq.fn_name.as_str()) {
            diags.push(diag_line(path, mq.line, "E-MODEL-QUERY", format!("duplicate query function name `{}`", mq.fn_name)));
        }
        let Some(m) = model_map.get(mq.model.as_str()) else {
            diags.push(diag_line(path, mq.line, "E-MODEL-QUERY", format!("model query `{}` references unknown model `{}`", mq.fn_name, mq.model)));
            continue;
        };
        let ctx = QueryCheckCtx { path, fn_name: &mq.fn_name, line: mq.line, model_map, table_map, vtab_map };
        let check_eager = |el: &Option<String>, diags: &mut Vec<Diagnostic>| {
            if let Some(ref assoc) = el {
                match m.find_assoc(assoc) {
                    Some(a) if a.kind == AssocKind::BelongsTo => {}
                    _ => ctx.err(diags, format!("model query `{}` eager_load `{assoc}` must be a `belongs_to` association on `{}`", mq.fn_name, m.name)),
                }
            }
        };
        match &mq.kind {
            ModelQueryKind::Count { filters, joins, .. }
            | ModelQueryKind::Exists { filters, joins } => {
                let jt = ctx.check_joins(m, joins, diags);
                ctx.check_filters(m, filters, &jt, diags);
            }
            ModelQueryKind::Find { eager_load } => check_eager(eager_load, diags),
            ModelQueryKind::List { filters, joins, order, eager_load, .. } => {
                let jt = ctx.check_joins(m, joins, diags);
                ctx.check_filters(m, filters, &jt, diags);
                for o in order { ctx.check_col(&m.table, &o.column, diags); }
                check_eager(eager_load, diags);
            }
            ModelQueryKind::Paginate { filters, order, eager_load } => {
                ctx.check_filters(m, filters, &empty_joins, diags);
                for o in order { ctx.check_col(&m.table, &o.column, diags); }
                check_eager(eager_load, diags);
            }
            ModelQueryKind::Includes { assoc, filters, order, .. } => {
                match m.find_assoc(assoc) {
                    None => ctx.err(diags, format!("model query `{}` includes unknown association `{assoc}` on `{}`", mq.fn_name, m.name)),
                    Some(a) if a.target_model.is_empty() => ctx.err(diags, format!("model query `{}` includes table-only association `{assoc}` without target model", mq.fn_name)),
                    Some(_) => {}
                }
                ctx.check_filters(m, filters, &empty_joins, diags);
                for o in order { ctx.check_col(&m.table, &o.column, diags); }
            }
            ModelQueryKind::GroupHaving { filters, group_by, order, .. } => {
                if group_by.is_empty() {
                    ctx.err(diags, format!("model query `{}` group_by cannot be empty", mq.fn_name));
                }
                ctx.check_filters(m, filters, &empty_joins, diags);
                for g in group_by { ctx.check_col(&m.table, g, diags); }
                for o in order { if o.column != "aggregate_count" { ctx.check_col(&m.table, &o.column, diags); } }
            }
            ModelQueryKind::UpsertAll { columns, conflict_cols, update_cols } => {
                if columns.is_empty() {
                    ctx.err(diags, format!("upsert_all `{}` requires at least one column", mq.fn_name));
                }
                for c in columns.iter().chain(conflict_cols.iter()).chain(update_cols.iter()) {
                    ctx.check_col(&m.table, c, diags);
                }
            }
            ModelQueryKind::First { filters, joins, order, .. } => {
                let jt = ctx.check_joins(m, joins, diags);
                ctx.check_filters(m, filters, &jt, diags);
                for o in order { ctx.check_col(&m.table, &o.column, diags); }
            }
            ModelQueryKind::Pick { column, filters, joins, order }
            | ModelQueryKind::Pluck { column, filters, joins, order, .. } => {
                ctx.check_col(&m.table, column, diags);
                let jt = ctx.check_joins(m, joins, diags);
                ctx.check_filters(m, filters, &jt, diags);
                for o in order { ctx.check_col(&m.table, &o.column, diags); }
            }
            ModelQueryKind::Aggregate { func, column, filters, joins } => {
                ctx.check_col(&m.table, column, diags);
                if matches!(func, AggregateFn::Sum | AggregateFn::Avg) {
                    if let Some(col_spec) = table_map.get(m.table.as_str()).and_then(|t| t.columns.iter().find(|c| c.name == *column)) {
                        if !col_spec.col_type.is_numeric() {
                            ctx.err(diags, format!("model query `{}` aggregate {} requires numeric column `{column}`", mq.fn_name, func.as_sql()));
                        }
                    }
                }
                let jt = ctx.check_joins(m, joins, diags);
                ctx.check_filters(m, filters, &jt, diags);
            }
            ModelQueryKind::Insert { columns, returning_col, .. } => {
                if columns.is_empty() {
                    ctx.err(diags, format!("insert `{}` requires at least one column", mq.fn_name));
                }
                for c in columns { ctx.check_col(&m.table, c, diags); }
                if let Some(ref rc) = returning_col { ctx.check_col(&m.table, rc, diags); }
            }
            ModelQueryKind::InsertFrom { source_model, source_filters, source_joins, dest_columns, select_exprs, .. } => {
                if dest_columns.is_empty() || dest_columns.len() != select_exprs.len() {
                    ctx.err(diags, format!("insert_from `{}` requires matching non-empty dest_columns and select_exprs", mq.fn_name));
                }
                for c in dest_columns { ctx.check_col(&m.table, c, diags); }
                let Some(src) = model_map.get(source_model.as_str()) else {
                    ctx.err(diags, format!("insert_from `{}` references unknown source model `{source_model}`", mq.fn_name));
                    continue;
                };
                let jt = ctx.check_joins(src, source_joins, diags);
                ctx.check_filters(src, source_filters, &jt, diags);
                for expr in select_exprs {
                    if let InsertFromExpr::Column(c) = expr {
                        ctx.check_col(&src.table, c, diags);
                    }
                }
            }
            ModelQueryKind::UpdateAll { set_columns, touch_updated_at, filters } => {
                if set_columns.is_empty() && !*touch_updated_at {
                    ctx.err(diags, format!("update_all `{}` requires at least one set column or touch_updated_at", mq.fn_name));
                }
                for c in set_columns { ctx.check_col(&m.table, c, diags); }
                if *touch_updated_at { ctx.check_col(&m.table, "updated_at", diags); }
                ctx.check_filters(m, filters, &empty_joins, diags);
            }
            ModelQueryKind::Becomes { filters, target_type } => {
                if target_type.trim().is_empty() {
                    ctx.err(diags, format!("becomes `{}` requires a target type", mq.fn_name));
                }
                ctx.check_filters(m, filters, &empty_joins, diags);
            }
            ModelQueryKind::DeleteAll { filters } => {
                ctx.check_filters(m, filters, &empty_joins, diags);
            }
            ModelQueryKind::Preload { includes, filters, order, .. } => {
                if includes.is_empty() {
                    ctx.err(diags, format!("model query `{}` preload requires at least one association", mq.fn_name));
                }
                ctx.check_include_nodes(m, includes, diags);
                ctx.check_filters(m, filters, &empty_joins, diags);
                for o in order { ctx.check_col(&m.table, &o.column, diags); }
            }
            ModelQueryKind::FindBatch { filters, .. } => {
                ctx.check_filters(m, filters, &empty_joins, diags);
            }
            ModelQueryKind::Destroy => {
                if let Err(msg) = build_destroy_plan(&m.name, ir) {
                    ctx.err(diags, msg);
                }
            }
        }
    }
}

fn validate_target_table_assoc(
    path: &str,
    m: &ModelSpec,
    a: &AssociationSpec,
    target_tbl: &TableSpec,
    diags: &mut Vec<Diagnostic>,
) {
    let label = if a.kind == AssocKind::HasOne { "has_one" } else { "has_many" };
    if !target_tbl.columns.iter().any(|c| c.name == a.foreign_key) {
        diags.push(diag_line(path, a.line, "E-MODEL-ASSOC", format!("{label} `{}` on model `{}` references missing foreign_key column `{}` on target table `{}`", a.name, m.name, a.foreign_key, target_tbl.name)));
    }
    if let Some(ref poly) = a.polymorphic_as {
        let type_col = format!("{poly}_type");
        if !target_tbl.columns.iter().any(|c| c.name == type_col) {
            diags.push(diag_line(path, a.line, "E-MODEL-ASSOC", format!("{label} `{}` on model `{}` with `as: :{poly}` requires column `{type_col}` on target table `{}`", a.name, m.name, target_tbl.name)));
        }
    }
}

fn resolve_assoc_table(a: &AssociationSpec, model_map: &BTreeMap<&str, &ModelSpec>) -> Option<String> {
    if let Some(ref tbl) = a.table_override {
        return Some(tbl.clone());
    }
    model_map.get(a.target_model.as_str()).map(|m| m.table.clone())
}

fn poly_pair(a: &AssociationSpec, owner_name: &str) -> Option<(String, String)> {
    a.polymorphic_as.as_ref().map(|p| (format!("{p}_type"), owner_name.to_string()))
}

fn poly_sql_prefix(poly: &Option<(String, String)>) -> String {
    match poly {
        Some((col, ty)) => format!("{col} = '{}' AND ", ty.replace('\'', "''")),
        None => String::new(),
    }
}

fn collect_descendant_cascades<'a>(
    parent: &'a ModelSpec,
    parent_subquery: &str,
    ir: &'a SqlIr,
    model_map: &BTreeMap<&'a str, &'a ModelSpec>,
    visiting: &mut Vec<&'a str>,
    restrict_steps: &mut Vec<DestroyStep>,
    action_steps: &mut Vec<DestroyStep>,
) -> Result<(), String> {
    for ga in &parent.associations {
        if ga.kind == AssocKind::BelongsTo {
            continue;
        }
        let Some(dep) = ga.dependent else { continue; };
        let Some(child_table) = resolve_assoc_table(ga, model_map) else { continue; };
        let poly = poly_pair(ga, &parent.name);
        let where_sql = format!("{}{} IN ({parent_subquery})", poly_sql_prefix(&poly), ga.foreign_key);
        match dep {
            DependentAction::RestrictWithError | DependentAction::RestrictWithException => {
                restrict_steps.push(DestroyStep::CascadeSubqueryRestrict {
                    table: child_table,
                    where_sql,
                    assoc_name: ga.name.clone(),
                });
            }
            DependentAction::Nullify => {
                action_steps.push(DestroyStep::CascadeSubqueryNullify {
                    table: child_table,
                    fk_col: ga.foreign_key.clone(),
                    where_sql,
                });
            }
            DependentAction::Destroy => {
                if !ga.target_model.is_empty() {
                    if let Some(child_model) = model_map.get(ga.target_model.as_str()) {
                        if visiting.contains(&child_model.name.as_str()) {
                            return Err(format!("circular dependent: :destroy cycle detected: {} -> {}", visiting.join(" -> "), child_model.name));
                        }
                        let child_pk = model_table(child_model, ir.schema.as_ref()).map(|t| model_primary_key(t).0).unwrap_or("id");
                        let child_subquery = format!("SELECT {child_pk} FROM {child_table} WHERE {where_sql}");
                        visiting.push(child_model.name.as_str());
                        collect_descendant_cascades(child_model, &child_subquery, ir, model_map, visiting, restrict_steps, action_steps)?;
                        visiting.pop();
                    }
                }
                action_steps.push(DestroyStep::CascadeSubqueryDelete { table: child_table, where_sql });
            }
            DependentAction::DeleteAll => {
                action_steps.push(DestroyStep::CascadeSubqueryDelete { table: child_table, where_sql });
            }
        }
    }
    Ok(())
}

/// Build the cycle-checked, restrict-first, leaf-first cascade destroy plan for `model_name`.
pub fn build_destroy_plan(model_name: &str, ir: &SqlIr) -> Result<Vec<DestroyStep>, String> {
    let model_map: BTreeMap<&str, &ModelSpec> = ir.models.iter().map(|m| (m.name.as_str(), m)).collect();
    let Some(owner) = model_map.get(model_name).copied() else {
        return Err(format!("unknown model `{model_name}`"));
    };
    let mut restrict_steps = Vec::new();
    let mut action_steps = Vec::new();
    for a in &owner.associations {
        if a.kind == AssocKind::BelongsTo {
            continue;
        }
        let Some(dep) = a.dependent else { continue; };
        let Some(target_table) = resolve_assoc_table(a, &model_map) else { continue; };
        let poly = poly_pair(a, &owner.name);
        match dep {
            DependentAction::RestrictWithError | DependentAction::RestrictWithException => {
                restrict_steps.push(DestroyStep::RestrictCheck {
                    table: target_table,
                    fk_col: a.foreign_key.clone(),
                    poly_type_col: poly,
                    assoc_name: a.name.clone(),
                });
            }
            DependentAction::Nullify => {
                action_steps.push(DestroyStep::Nullify {
                    table: target_table,
                    fk_col: a.foreign_key.clone(),
                    poly_type_col: poly,
                });
            }
            DependentAction::DeleteAll => {
                action_steps.push(DestroyStep::DeleteChild {
                    table: target_table,
                    fk_col: a.foreign_key.clone(),
                    poly_type_col: poly,
                });
            }
            DependentAction::Destroy => {
                if !a.target_model.is_empty() {
                    if let Some(child_model) = model_map.get(a.target_model.as_str()) {
                        if child_model.name == owner.name {
                            return Err(format!("circular dependent: :destroy cycle detected: {} -> {}", owner.name, child_model.name));
                        }
                        let child_pk = model_table(child_model, ir.schema.as_ref()).map(|t| model_primary_key(t).0).unwrap_or("id");
                        let child_subquery = format!("SELECT {child_pk} FROM {target_table} WHERE {}{} = :id", poly_sql_prefix(&poly), a.foreign_key);
                        let mut visiting = vec![owner.name.as_str(), child_model.name.as_str()];
                        collect_descendant_cascades(child_model, &child_subquery, ir, &model_map, &mut visiting, &mut restrict_steps, &mut action_steps)?;
                    }
                }
                action_steps.push(DestroyStep::DeleteChild {
                    table: target_table,
                    fk_col: a.foreign_key.clone(),
                    poly_type_col: poly,
                });
            }
        }
    }
    restrict_steps.extend(action_steps);
    Ok(restrict_steps)
}
