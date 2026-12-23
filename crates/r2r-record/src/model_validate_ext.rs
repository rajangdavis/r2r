/// Validation for STI inheritance, concerns, expressions, enums, and `through:` associations.
use crate::ir::SqlIr;
use crate::model::{AssocKind, ModelSpec};
use crate::model_ext::{is_model_name, CallbackEvent, EnumSpec, ExprSpec};
use crate::util::extract_sql_placeholders;
use crate::schema::TableSpec;
use r2r_core::diagnostic::{Diagnostic, Span};
use r2r_core::types::ScalarType;
use std::collections::{BTreeMap, BTreeSet};

fn diag_line(path: &str, line: usize, code: &str, msg: impl Into<String>) -> Diagnostic {
    let l = line.max(1);
    Diagnostic::at(path, Span { line: l, col: 1, end_line: l, end_col: 1 }, code, msg)
}

/// Adopt each STI subclass's table from its parent model before validation and codegen.
pub fn hydrate_sti_tables(ir: &mut SqlIr) {
    let parents: BTreeMap<String, String> = ir
        .models
        .iter()
        .map(|m| (m.name.clone(), m.table.clone()))
        .collect();
    for model in &mut ir.models {
        ir.queries.extend(std::mem::take(&mut model.queries));
        ir.executes.extend(std::mem::take(&mut model.executes));
        ir.records.extend(std::mem::take(&mut model.records));
        let Some(parent) = model.inherits_from.clone() else { continue };
        if let Some(table) = parents.get(&parent) {
            model.table = table.clone();
        }
    }
}

/// Validate every declarative model extension attached to `ir.models`.
pub fn validate_model_ext(
    path: &str,
    ir: &SqlIr,
    model_map: &BTreeMap<&str, &ModelSpec>,
    table_map: &BTreeMap<&str, &TableSpec>,
    diags: &mut Vec<Diagnostic>,
) {
    for model in &ir.models {
        let table = table_map.get(model.table.as_str()).copied();
        let own_cols: BTreeSet<&str> = table
            .map(|t| t.columns.iter().map(|c| c.name.as_str()).collect())
            .unwrap_or_default();
        validate_sti(path, ir, model, model_map, table, diags);
        validate_includes(path, ir, model, diags);
        validate_exprs(path, model, &model.exprs, diags);
        for concern in ir.concerns.iter().filter(|c| model.includes.contains(&c.name)) {
            validate_exprs(path, model, &concern.exprs, diags);
        }
        validate_scopes(path, model, diags);
        for spec in &model.enums {
            validate_enum(path, model, spec, &own_cols, diags);
        }
        validate_through(path, model, model_map, diags);
    }
    let mut concern_names = BTreeSet::new();
    for concern in &ir.concerns {
        if !concern_names.insert(concern.name.as_str()) {
            diags.push(diag_line(path, concern.line, "E-SQL-CONCERN", format!("duplicate concern `{}`", concern.name)));
        }
        validate_exprs_raw(path, &concern.name, &concern.exprs, diags);
    }
    validate_exprs_raw(path, "top-level", &ir.exprs, diags);
    crate::model_reader_r2::validate_model_r2(path, ir, model_map, table_map, diags);
    crate::model_reader_r2b::validate_model_r2b(path, ir, model_map, table_map, diags);
    crate::model_digests::validate_model_digests_all(path, ir, model_map, table_map, diags);
}

fn validate_sti(
    path: &str,
    ir: &SqlIr,
    model: &ModelSpec,
    model_map: &BTreeMap<&str, &ModelSpec>,
    table: Option<&TableSpec>,
    diags: &mut Vec<Diagnostic>,
) {
    let Some(parent_name) = model.inherits_from.as_deref() else { return };
    let Some(parent) = model_map.get(parent_name) else {
        diags.push(diag_line(path, model.line, "E-SQL-STI", format!("model `{}` inherits from unknown model `{parent_name}`", model.name)));
        return;
    };
    if parent.inherits_from.is_some() {
        diags.push(diag_line(path, model.line, "E-SQL-STI", format!("model `{}` inherits from `{parent_name}`, which is itself an STI subclass (one level only)", model.name)));
    }
    if model.table != parent.table {
        diags.push(diag_line(path, model.line, "E-SQL-STI", format!("model `{}` must reuse parent table `{}`, found `{}`", model.name, parent.table, model.table)));
    }
    if ir.schema.is_some() {
        match table {
            None => diags.push(diag_line(path, model.line, "E-SQL-STI", format!("STI subclass `{}` references missing table `{}`", model.name, model.table))),
            Some(t) => match t.columns.iter().find(|c| c.name == "type") {
                Some(col) => {
                    if !col.col_type.is_text_like() {
                        diags.push(diag_line(path, model.line, "E-SQL-STI", format!("STI table `{}` has a non-string `type` column", t.name)));
                    }
                }
                None => diags.push(diag_line(path, model.line, "E-SQL-STI", format!("STI table `{}` is missing the `type` column", t.name))),
            },
        }
    }
    if let Some(class_name) = model.class_name.as_deref() {
        if !is_model_name(class_name) {
            diags.push(diag_line(path, model.line, "E-SQL-STI", format!("invalid STI class name `{class_name}`")));
        }
    }
}

fn validate_includes(path: &str, ir: &SqlIr, model: &ModelSpec, diags: &mut Vec<Diagnostic>) {
    let mut seen = BTreeSet::new();
    for include in &model.includes {
        if !seen.insert(include.as_str()) {
            diags.push(diag_line(path, model.line, "E-SQL-CONCERN", format!("model `{}` includes concern `{include}` twice", model.name)));
            continue;
        }
        if !ir.concerns.iter().any(|c| &c.name == include) {
            diags.push(diag_line(path, model.line, "E-SQL-CONCERN", format!("model `{}` includes unknown concern `{include}`", model.name)));
        }
    }
    let included: Vec<&crate::model_ext::ConcernSpec> =
        ir.concerns.iter().filter(|c| model.includes.contains(&c.name)).collect();
    let mut expr_owner: BTreeMap<&str, &str> = model.exprs.iter().map(|e| (e.name.as_str(), "model")).collect();
    let mut scope_owner: BTreeMap<&str, &str> = model.scopes.iter().map(|s| (s.name.as_str(), "model")).collect();
    for concern in included {
        for expr in &concern.exprs {
            if let Some(prev) = expr_owner.insert(expr.name.as_str(), concern.name.as_str()) {
                diags.push(diag_line(path, expr.line, "E-SQL-CONCERN", format!("expr `{}` on model `{}` is declared by both `{prev}` and `{}`", expr.name, model.name, concern.name)));
            }
        }
        for scope in &concern.scopes {
            if let Some(prev) = scope_owner.insert(scope.name.as_str(), concern.name.as_str()) {
                diags.push(diag_line(path, scope.line, "E-SQL-CONCERN", format!("scope `{}` on model `{}` is declared by both `{prev}` and `{}`", scope.name, model.name, concern.name)));
            }
        }
    }
}

fn validate_exprs(path: &str, model: &ModelSpec, exprs: &[ExprSpec], diags: &mut Vec<Diagnostic>) {
    let mut seen = BTreeSet::new();
    for expr in exprs {
        if !seen.insert(expr.name.as_str()) {
            diags.push(diag_line(path, expr.line, "E-SQL-EXPR", format!("duplicate expr `{}` on model `{}`", expr.name, model.name)));
        }
        validate_expr(path, expr, diags);
    }
}

fn validate_exprs_raw(path: &str, owner: &str, exprs: &[ExprSpec], diags: &mut Vec<Diagnostic>) {
    let mut seen = BTreeSet::new();
    for expr in exprs {
        if !seen.insert(expr.name.as_str()) {
            diags.push(diag_line(path, expr.line, "E-SQL-EXPR", format!("duplicate expr `{}` on `{owner}`", expr.name)));
        }
        validate_expr(path, expr, diags);
    }
}

fn validate_expr(path: &str, expr: &ExprSpec, diags: &mut Vec<Diagnostic>) {
    if !matches!(expr.ty, ScalarType::String | ScalarType::I64 | ScalarType::F64 | ScalarType::Bool) {
        diags.push(diag_line(path, expr.line, "E-SQL-EXPR", format!("expr `{}` must be typed as string, i64, f64, or bool", expr.name)));
    }
    if expr.sql.trim().is_empty() {
        diags.push(diag_line(path, expr.line, "E-SQL-EXPR", format!("expr `{}` has empty SQL", expr.name)));
    }
    let declared: BTreeSet<&str> = expr.args.iter().map(|a| a.name.as_str()).collect();
    for placeholder in extract_sql_placeholders(&expr.sql) {
        if !declared.contains(placeholder.as_str()) {
            diags.push(diag_line(path, expr.line, "E-SQL-EXPR", format!("expr `{}` uses placeholder `:{placeholder}` without declaring it in `args:`", expr.name)));
        }
    }
}

fn validate_scopes(path: &str, model: &ModelSpec, diags: &mut Vec<Diagnostic>) {
    let mut seen = BTreeSet::new();
    for scope in &model.scopes {
        if !seen.insert(scope.name.as_str()) {
            diags.push(diag_line(path, scope.line, "E-SQL-SCOPE", format!("duplicate scope `{}` on model `{}`", scope.name, model.name)));
        }
        if scope.body_source.trim().is_empty() {
            diags.push(diag_line(path, scope.line, "E-SQL-SCOPE", format!("scope `{}` on model `{}` has an empty body", scope.name, model.name)));
        }
    }
}

fn validate_enum(
    path: &str,
    model: &ModelSpec,
    spec: &EnumSpec,
    own_cols: &BTreeSet<&str>,
    diags: &mut Vec<Diagnostic>,
) {
    if !own_cols.is_empty() && !own_cols.contains(spec.column.as_str()) {
        diags.push(diag_line(path, spec.line, "E-SQL-ENUM", format!("enum `{}` on model `{}` references missing column `{}`", spec.name, model.name, spec.column)));
    }
    if spec.variants.is_empty() {
        diags.push(diag_line(path, spec.line, "E-SQL-ENUM", format!("enum `{}` on model `{}` requires at least one variant", spec.name, model.name)));
    }
    let mut names = BTreeSet::new();
    let mut scopes = BTreeSet::new();
    for variant in &spec.variants {
        if !names.insert(variant.name.as_str()) {
            diags.push(diag_line(path, spec.line, "E-SQL-ENUM", format!("duplicate enum variant `{}` on model `{}`", variant.name, model.name)));
        }
        if !scopes.insert(spec.scope_name(&variant.name)) {
            diags.push(diag_line(path, spec.line, "E-SQL-ENUM", format!("duplicate derived scope `{}` on model `{}`", spec.scope_name(&variant.name), model.name)));
        }
    }
}

fn validate_through(
    path: &str,
    model: &ModelSpec,
    model_map: &BTreeMap<&str, &ModelSpec>,
    diags: &mut Vec<Diagnostic>,
) {
    for assoc in &model.associations {
        let Some(mid_name) = assoc.through.as_deref() else { continue };
        if assoc.kind == AssocKind::BelongsTo {
            diags.push(diag_line(path, assoc.line, "E-SQL-THROUGH", format!("belongs_to `{}` on model `{}` does not support `through:`", assoc.name, model.name)));
            continue;
        }
        let Some(mid) = model.find_assoc(mid_name) else {
            diags.push(diag_line(path, assoc.line, "E-SQL-THROUGH", format!("`through:` association `{mid_name}` on model `{}` is not declared", model.name)));
            continue;
        };
        let Some(mid_target) = model_map.get(mid.target_model.as_str()) else {
            diags.push(diag_line(path, assoc.line, "E-SQL-THROUGH", format!("`through:` association `{mid_name}` references unknown model `{}`", mid.target_model)));
            continue;
        };
        if mid_target.name == assoc.target_model {
            continue;
        }
        let hop_ok = mid_target.associations.iter().any(|hop| {
            hop.target_model == assoc.target_model
                || crate::util::to_snake(&hop.target_model) == crate::util::to_snake(&assoc.target_model)
        });
        if !hop_ok {
            diags.push(diag_line(path, assoc.line, "E-SQL-THROUGH", format!("`through:` association `{mid_name}` on model `{}` cannot reach model `{}`", model.name, assoc.target_model)));
        }
    }
}

/// Validate `has_secure_password`, model methods, and lifecycle callbacks.
pub fn validate_model_behavior(
    path: &str,
    ir: &SqlIr,
    table_map: &BTreeMap<&str, &TableSpec>,
    diags: &mut Vec<Diagnostic>,
) {
    for model in &ir.models {
        let own_cols: BTreeSet<&str> = table_map
            .get(model.table.as_str())
            .map(|t| t.columns.iter().map(|c| c.name.as_str()).collect())
            .unwrap_or_default();
        validate_password(path, ir, model, &own_cols, diags);
        validate_model_methods(path, model, diags);
        validate_callbacks(path, model, diags);
    }
}

fn validate_password(
    path: &str,
    ir: &SqlIr,
    model: &ModelSpec,
    own_cols: &BTreeSet<&str>,
    diags: &mut Vec<Diagnostic>,
) {
    let Some(ref password) = model.password else { return };
    if !own_cols.is_empty() && !own_cols.contains(password.column.as_str()) {
        diags.push(diag_line(path, password.line, "E-MODEL-PASSWORD",
            format!("has_secure_password on model `{}` reads missing digest column `{}` on table `{}`", model.name, password.column, model.table)));
    }
    let Some(ref lookup) = password.lookup_query else { return };
    let known = ir.queries.iter().any(|q| &q.name == lookup)
        || ir.executes.iter().any(|e| &e.name == lookup)
        || ir.model_queries.iter().any(|q| &q.fn_name == lookup)
        || model.methods.iter().any(|m| &m.name == lookup);
    if !known {
        diags.push(diag_line(path, password.line, "E-MODEL-PASSWORD",
            format!("has_secure_password lookup `{lookup}` on model `{}` names no query, execute, model query, or model method", model.name)));
    }
}

fn validate_model_methods(path: &str, model: &ModelSpec, diags: &mut Vec<Diagnostic>) {
    let mut seen = BTreeSet::new();
    for method in &model.methods {
        if !seen.insert((method.is_class, method.name.as_str())) {
            diags.push(diag_line(path, method.line, "E-MODEL-DEF",
                format!("duplicate `def` `{}` on model `{}`", method.name, model.name)));
        }
        if method.body_source.trim().is_empty() {
            diags.push(diag_line(path, method.line, "E-MODEL-DEF",
                format!("`def {}` on model `{}` has an empty body", method.name, model.name)));
        }
    }
}

fn validate_callbacks(path: &str, model: &ModelSpec, diags: &mut Vec<Diagnostic>) {
    let mut seen = BTreeSet::new();
    for callback in &model.callbacks {
        match (&callback.target_name, &callback.body_source) {
            (Some(target), None) => {
                if !is_callback_target(target) {
                    diags.push(diag_line(path, callback.line, "E-MODEL-CALLBACK",
                        format!("`{}` target `{target}` on model `{}` must be a snake_case statement name", callback.kind.as_dsl(), model.name)));
                }
            }
            (None, Some(body)) => {
                if body.trim().is_empty() {
                    diags.push(diag_line(path, callback.line, "E-MODEL-CALLBACK",
                        format!("`{}` block on model `{}` is empty", callback.kind.as_dsl(), model.name)));
                }
            }
            (None, None) => {
                diags.push(diag_line(path, callback.line, "E-MODEL-CALLBACK",
                    format!("`{}` on model `{}` declares neither a statement nor a block", callback.kind.as_dsl(), model.name)));
            }
            (Some(_), Some(_)) => {
                diags.push(diag_line(path, callback.line, "E-MODEL-CALLBACK",
                    format!("`{}` on model `{}` declares both a statement and a block", callback.kind.as_dsl(), model.name)));
            }
        }
        if !callback.on.is_empty() && !callback.kind.accepts_on() {
            diags.push(diag_line(path, callback.line, "E-MODEL-CALLBACK",
                format!("`{}` on model `{}` does not accept `on:`", callback.kind.as_dsl(), model.name)));
        }
        if callback.kind.is_validation() && callback.on.contains(&CallbackEvent::Destroy) {
            diags.push(diag_line(path, callback.line, "E-MODEL-CALLBACK",
                format!("`{}` on model `{}` does not support `on: :destroy`", callback.kind.as_dsl(), model.name)));
        }
        if let Some(ref target) = callback.target_name {
            let mut on_key = callback.on.clone();
            on_key.sort();
            let key = (
                callback.kind.as_dsl(),
                target.as_str(),
                on_key,
                callback.if_cond.as_deref(),
                callback.unless_cond.as_deref(),
            );
            if !seen.insert(key) {
                diags.push(diag_line(path, callback.line, "E-MODEL-CALLBACK",
                    format!("duplicate `{} :{target}` on model `{}`", callback.kind.as_dsl(), model.name)));
            }
        }
    }
}

fn is_callback_target(name: &str) -> bool {
    let base = name.strip_suffix('?').or_else(|| name.strip_suffix('!')).unwrap_or(name);
    !base.is_empty()
        && base.chars().next().is_some_and(|c| c.is_ascii_lowercase())
        && base.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
}

/// Expand included model concerns (associations, validations, custom validations, attachments,
/// enums, methods, callbacks) onto each model before route query collection and validation.
pub fn expand_model_concerns(sql: &mut SqlIr) {
    if sql.concerns.is_empty() || sql.models.is_empty() {
        return;
    }
    let concerns = sql.concerns.clone();
    for model in &mut sql.models {
        let owner_fk = format!("{}_id", crate::util::to_snake(&model.name));
        for inc in &model.includes {
            let Some(c) = concerns.iter().find(|c| &c.name == inc) else { continue };
            for a in &c.associations {
                if !model.associations.iter().any(|x| x.name == a.name) {
                    let mut cloned = a.clone();
                    if cloned.foreign_key == "_id" {
                        cloned.foreign_key = owner_fk.clone();
                    }
                    model.associations.push(cloned);
                }
            }
            for v in &c.validations { model.validations.push(v.clone()); }
            for cv in &c.custom_validations { model.custom_validations.push(cv.clone()); }
            for att in &c.attachments {
                if !model.attachments.iter().any(|x| x.name == att.name) {
                    model.attachments.push(att.clone());
                }
            }
            for e in &c.enums {
                if !model.enums.iter().any(|x| x.column == e.column) {
                    model.enums.push(e.clone());
                }
            }
            for m in &c.methods {
                if !model.methods.iter().any(|x| x.is_class == m.is_class && x.name == m.name) {
                    model.methods.push(m.clone());
                }
            }
            for cb in &c.callbacks {
                let dup = model.callbacks.iter().any(|x| {
                    x.kind == cb.kind
                        && x.target_name == cb.target_name
                        && x.body_source == cb.body_source
                        && x.on == cb.on
                        && x.if_cond == cb.if_cond
                        && x.unless_cond == cb.unless_cond
                });
                if !dup {
                    model.callbacks.push(cb.clone());
                }
            }
            for enc in &c.encrypts {
                if !model.encrypts.iter().any(|x| x.columns == enc.columns) {
                    model.encrypts.push(enc.clone());
                }
            }
            for dig in &c.digests {
                if !model.digests.iter().any(|x| x.columns == dig.columns) {
                    model.digests.push(dig.clone());
                }
            }
            for tg in &c.token_generators {
                if !model.token_generators.iter().any(|x| x.purpose == tg.purpose) {
                    model.token_generators.push(tg.clone());
                }
            }
            if model.connects_to.is_none() {
                model.connects_to = c.connects_to.clone();
            }
        }
    }
}
