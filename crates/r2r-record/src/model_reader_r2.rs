//! Prism parsers and compile-time validators for Wave R2a model declarations:
//! `normalizes`, `accepts_nested_attributes_for`, `locking_column`, `strict_loading`,
//! and `counter_cache`.

use crate::ir::SqlIr;
use crate::model::{AssocKind, ModelSpec};
use crate::model_r2::{
    counter_cache_column, NestedAttrsSpec, NormalizeSpec, RejectIfSpec, StrictLoadingMode,
};
use crate::model_reader::{diag_loc, is_snake_ident};
use crate::schema::{is_sql_ident, SchemaColType, TableSpec};
use r2r_core::diagnostic::{CompileError, Diagnostic, LineIndex, Span};
use r2r_core::prism_util::{self, DslCall};
use r2r_core::types::{ScalarType, RUST_KW};
use std::collections::{BTreeMap, BTreeSet};

fn diag_line(path: &str, line: usize, code: &str, msg: impl Into<String>) -> Diagnostic {
    let l = line.max(1);
    Diagnostic::at(path, Span { line: l, col: 1, end_line: l, end_col: 1 }, code, msg)
}

fn source_slice<'a>(source: &'a str, loc: &ruby_prism::Location<'_>) -> &'a str {
    let (start, stop) = prism_util::loc_byte_range(source, loc);
    source.get(start..stop).unwrap_or("")
}

fn extract_single_block_param(
    path: &str,
    source: &str,
    index: &LineIndex,
    params_node: Option<ruby_prism::Node<'_>>,
    err_loc: &ruby_prism::Location<'_>,
) -> Result<String, CompileError> {
    let Some(pnode) = params_node else {
        return Err(diag_loc(path, source, index, err_loc, "E-MODEL-NORMALIZE", "`normalizes` requires a single parameter (e.g. `->(v) { ... }`)"));
    };
    let Some(bp) = pnode.as_block_parameters_node() else {
        return Err(diag_loc(path, source, index, &pnode.location(), "E-MODEL-NORMALIZE", "`normalizes` requires a single named parameter"));
    };
    let Some(ps) = bp.parameters() else {
        return Err(diag_loc(path, source, index, &pnode.location(), "E-MODEL-NORMALIZE", "`normalizes` requires a single named parameter"));
    };
    let unsupported = !ps.optionals().is_empty()
        || !ps.posts().is_empty()
        || !ps.keywords().is_empty()
        || ps.rest().is_some()
        || ps.keyword_rest().is_some()
        || ps.block().is_some();
    let reqs: Vec<_> = ps.requireds().iter().collect();
    if unsupported || reqs.len() != 1 {
        return Err(diag_loc(path, source, index, &ps.location(), "E-MODEL-NORMALIZE", "`normalizes` expects exactly one plain parameter"));
    }
    let Some(rp) = reqs[0].as_required_parameter_node() else {
        return Err(diag_loc(path, source, index, &reqs[0].location(), "E-MODEL-NORMALIZE", "`normalizes` expects a plain parameter identifier"));
    };
    let pname = String::from_utf8_lossy(rp.name().as_slice()).into_owned();
    if !is_snake_ident(&pname) {
        return Err(diag_loc(path, source, index, &reqs[0].location(), "E-MODEL-NORMALIZE", format!("invalid normalizer parameter `{pname}`")));
    }
    Ok(pname)
}

/// Parse `normalizes :email, :username, with: ->(v) { v.strip.downcase }, apply_to_nil: false`.
pub fn parse_normalizes_call(
    path: &str,
    source: &str,
    call: &DslCall<'_>,
    index: &LineIndex,
) -> Result<NormalizeSpec, CompileError> {
    if call.pos.is_empty() {
        return Err(diag_loc(path, source, index, &call.loc, "E-MODEL-NORMALIZE", "`normalizes` requires at least one column symbol"));
    }
    let mut columns = Vec::with_capacity(call.pos.len());
    let mut seen = BTreeSet::new();
    for node in &call.pos {
        let col = prism_util::as_symbol_or_string(node).ok_or_else(|| {
            diag_loc(path, source, index, &node.location(), "E-MODEL-NORMALIZE", "`normalizes` columns must be symbols or strings")
        })?;
        if !is_sql_ident(&col) || RUST_KW.contains(&col.as_str()) {
            return Err(diag_loc(path, source, index, &node.location(), "E-MODEL-NORMALIZE", format!("invalid column `{col}` in `normalizes`")));
        }
        if !seen.insert(col.clone()) {
            return Err(diag_loc(path, source, index, &node.location(), "E-MODEL-NORMALIZE", format!("duplicate column `{col}` in `normalizes`")));
        }
        columns.push(col);
    }
    let mut apply_to_nil = false;
    let mut with_node: Option<&ruby_prism::Node<'_>> = None;
    for (k, kloc, val) in &call.kw {
        match k.as_str() {
            "with" => with_node = Some(val),
            "apply_to_nil" => {
                apply_to_nil = prism_util::as_bool(val).ok_or_else(|| {
                    diag_loc(path, source, index, &val.location(), "E-MODEL-NORMALIZE", "`apply_to_nil:` must be true or false")
                })?;
            }
            other => {
                return Err(diag_loc(path, source, index, kloc, "E-MODEL-NORMALIZE", format!("unknown `normalizes` option `{other}` (expected `with` or `apply_to_nil`)")));
            }
        }
    }
    let (param_name, expr_source) = match (with_node, &call.block) {
        (Some(wn), None) => {
            let Some(lam) = wn.as_lambda_node() else {
                return Err(diag_loc(path, source, index, &wn.location(), "E-MODEL-NORMALIZE", "`with:` must be a stabby lambda `->(v) { ... }`"));
            };
            let pname = extract_single_block_param(path, source, index, lam.parameters(), &wn.location())?;
            let Some(body) = lam.body() else {
                return Err(diag_loc(path, source, index, &wn.location(), "E-MODEL-NORMALIZE", "`normalizes` lambda body cannot be empty"));
            };
            let expr = source_slice(source, &body.location()).trim().to_string();
            if expr.is_empty() {
                return Err(diag_loc(path, source, index, &body.location(), "E-MODEL-NORMALIZE", "`normalizes` lambda body cannot be empty"));
            }
            (pname, expr)
        }
        (None, Some(blk)) => {
            let pname = extract_single_block_param(path, source, index, blk.parameters(), &blk.location())?;
            let Some(body) = blk.body() else {
                return Err(diag_loc(path, source, index, &blk.location(), "E-MODEL-NORMALIZE", "`normalizes` block body cannot be empty"));
            };
            let expr = source_slice(source, &body.location()).trim().to_string();
            if expr.is_empty() {
                return Err(diag_loc(path, source, index, &body.location(), "E-MODEL-NORMALIZE", "`normalizes` block body cannot be empty"));
            }
            (pname, expr)
        }
        (Some(_), Some(_)) => {
            return Err(diag_loc(path, source, index, &call.loc, "E-MODEL-NORMALIZE", "`normalizes` takes either `with:` or a block, not both"));
        }
        (None, None) => {
            return Err(diag_loc(path, source, index, &call.loc, "E-MODEL-NORMALIZE", "`normalizes` requires `with: ->(v) { ... }` or a `{ |v| ... }` block"));
        }
    };
    let line = prism_util::node_token_span(index, source, &call.loc).line;
    Ok(NormalizeSpec { columns, param_name, expr_source, apply_to_nil, line })
}

/// Parse `accepts_nested_attributes_for :comments, :tags, allow_destroy: true, ...`.
pub fn parse_nested_attributes_call(
    path: &str,
    source: &str,
    call: &DslCall<'_>,
    index: &LineIndex,
) -> Result<Vec<NestedAttrsSpec>, CompileError> {
    if call.block.is_some() {
        return Err(diag_loc(path, source, index, &call.loc, "E-MODEL-NESTED", "`accepts_nested_attributes_for` does not accept a block"));
    }
    if call.pos.is_empty() {
        return Err(diag_loc(path, source, index, &call.loc, "E-MODEL-NESTED", "`accepts_nested_attributes_for` requires at least one association name"));
    }
    let mut assocs = Vec::with_capacity(call.pos.len());
    let mut seen = BTreeSet::new();
    for node in &call.pos {
        let assoc = prism_util::as_symbol_or_string(node).ok_or_else(|| {
            diag_loc(path, source, index, &node.location(), "E-MODEL-NESTED", "`accepts_nested_attributes_for` arguments must be association symbols")
        })?;
        if !is_snake_ident(&assoc) || RUST_KW.contains(&assoc.as_str()) {
            return Err(diag_loc(path, source, index, &node.location(), "E-MODEL-NESTED", format!("invalid association name `{assoc}` in `accepts_nested_attributes_for`")));
        }
        if !seen.insert(assoc.clone()) {
            return Err(diag_loc(path, source, index, &node.location(), "E-MODEL-NESTED", format!("duplicate association `{assoc}` in `accepts_nested_attributes_for`")));
        }
        assocs.push(assoc);
    }
    let mut allow_destroy = false;
    let mut update_only = false;
    let mut reject_if = None;
    let mut limit = None;
    for (k, kloc, val) in &call.kw {
        match k.as_str() {
            "allow_destroy" => {
                allow_destroy = prism_util::as_bool(val).ok_or_else(|| {
                    diag_loc(path, source, index, &val.location(), "E-MODEL-NESTED", "`allow_destroy:` must be true or false")
                })?;
            }
            "update_only" => {
                update_only = prism_util::as_bool(val).ok_or_else(|| {
                    diag_loc(path, source, index, &val.location(), "E-MODEL-NESTED", "`update_only:` must be true or false")
                })?;
            }
            "reject_if" => {
                let raw = prism_util::as_symbol_or_string(val).ok_or_else(|| {
                    diag_loc(path, source, index, &val.location(), "E-MODEL-NESTED", "`reject_if:` must be `:all_blank` or a method symbol")
                })?;
                if raw == "all_blank" {
                    reject_if = Some(RejectIfSpec::AllBlank);
                } else {
                    let base = raw.strip_suffix('?').unwrap_or(&raw);
                    if !is_snake_ident(base) || RUST_KW.contains(&base) {
                        return Err(diag_loc(path, source, index, &val.location(), "E-MODEL-NESTED", format!("invalid `reject_if:` method `{raw}`")));
                    }
                    reject_if = Some(RejectIfSpec::Method(raw));
                }
            }
            "limit" => {
                let n = prism_util::as_i64(val).ok_or_else(|| {
                    diag_loc(path, source, index, &val.location(), "E-MODEL-NESTED", "`limit:` must be a non-negative integer")
                })?;
                if n < 0 {
                    return Err(diag_loc(path, source, index, &val.location(), "E-MODEL-NESTED", "`limit:` must be >= 1"));
                }
                limit = Some(n as usize);
            }
            other => {
                return Err(diag_loc(path, source, index, kloc, "E-MODEL-NESTED", format!("unknown `accepts_nested_attributes_for` option `{other}` (expected `allow_destroy`, `update_only`, `reject_if`, or `limit`)")));
            }
        }
    }
    let line = prism_util::node_token_span(index, source, &call.loc).line;
    Ok(assocs
        .into_iter()
        .map(|assoc_name| NestedAttrsSpec {
            assoc_name,
            allow_destroy,
            update_only,
            reject_if: reject_if.clone(),
            limit,
            line,
        })
        .collect())
}

/// Parse `locking_column :my_lock` or `locking_column false`.
pub fn parse_locking_column_call(
    path: &str,
    source: &str,
    call: &DslCall<'_>,
    index: &LineIndex,
) -> Result<(Option<String>, Option<bool>), CompileError> {
    if call.block.is_some() || !call.kw.is_empty() || call.pos.len() != 1 {
        return Err(diag_loc(path, source, index, &call.loc, "E-MODEL-LOCK", "`locking_column` requires a single column symbol or `false`"));
    }
    let arg = &call.pos[0];
    if let Some(b) = prism_util::as_bool(arg) {
        return Ok((None, Some(b)));
    }
    let Some(col) = prism_util::as_symbol_or_string(arg) else {
        return Err(diag_loc(path, source, index, &arg.location(), "E-MODEL-LOCK", "`locking_column` must be a column symbol or `false`"));
    };
    if !is_sql_ident(&col) || RUST_KW.contains(&col.as_str()) {
        return Err(diag_loc(path, source, index, &arg.location(), "E-MODEL-LOCK", format!("invalid `locking_column` `{col}`")));
    }
    Ok((Some(col), Some(true)))
}

/// Parse `strict_loading true | false | :all | :n_plus_one_only`.
pub fn parse_strict_loading_call(
    path: &str,
    source: &str,
    call: &DslCall<'_>,
    index: &LineIndex,
) -> Result<StrictLoadingMode, CompileError> {
    if call.block.is_some() || !call.kw.is_empty() || call.pos.len() > 1 {
        return Err(diag_loc(path, source, index, &call.loc, "E-MODEL-STRICT", "`strict_loading` takes at most one argument (`true`, `false`, `:all`, or `:n_plus_one_only`)"));
    }
    let Some(arg) = call.pos.first() else {
        return Ok(StrictLoadingMode::All);
    };
    if let Some(b) = prism_util::as_bool(arg) {
        return Ok(if b { StrictLoadingMode::All } else { StrictLoadingMode::None });
    }
    let Some(mode) = prism_util::as_symbol_or_string(arg) else {
        return Err(diag_loc(path, source, index, &arg.location(), "E-MODEL-STRICT", "`strict_loading` argument must be `true`, `false`, `:all`, or `:n_plus_one_only`"));
    };
    match mode.as_str() {
        "all" => Ok(StrictLoadingMode::All),
        "n_plus_one_only" => Ok(StrictLoadingMode::NPlusOneOnly),
        other => Err(diag_loc(path, source, index, &arg.location(), "E-MODEL-STRICT", format!("unsupported `strict_loading` mode `{other}` (expected `:all` or `:n_plus_one_only`)"))),
    }
}

/// Validate Wave R2a declarations (`counter_cache`, `normalizes`, `nested_attributes`, `locking_column`).
pub fn validate_model_r2(
    path: &str,
    ir: &SqlIr,
    model_map: &BTreeMap<&str, &ModelSpec>,
    table_map: &BTreeMap<&str, &TableSpec>,
    diags: &mut Vec<Diagnostic>,
) {
    for model in &ir.models {
        let table = table_map.get(model.table.as_str()).copied();
        validate_counter_caches(path, ir, model, model_map, table_map, diags);
        validate_normalizes(path, model, table, diags);
        validate_nested_attrs(path, model, model_map, diags);
        validate_locking_column(path, model, table, diags);
    }
}

fn validate_counter_caches(
    path: &str,
    ir: &SqlIr,
    model: &ModelSpec,
    model_map: &BTreeMap<&str, &ModelSpec>,
    table_map: &BTreeMap<&str, &TableSpec>,
    diags: &mut Vec<Diagnostic>,
) {
    for assoc in &model.associations {
        let Some(col_name) = counter_cache_column(model, assoc) else { continue };
        if assoc.kind != AssocKind::BelongsTo {
            diags.push(diag_line(
                path,
                assoc.line,
                "E-MODEL-COUNTER-CACHE",
                format!("`counter_cache:` on `{}` of model `{}` is only supported on `belongs_to`", assoc.name, model.name),
            ));
            continue;
        }
        if ir.schema.is_none() {
            continue;
        }
        let parent_table = assoc
            .table_override
            .as_deref()
            .and_then(|t| table_map.get(t).copied())
            .or_else(|| {
                model_map
                    .get(assoc.target_model.as_str())
                    .and_then(|pm| table_map.get(pm.table.as_str()).copied())
            });
        let Some(pt) = parent_table else {
            diags.push(diag_line(
                path,
                assoc.line,
                "E-MODEL-COUNTER-CACHE",
                format!("`counter_cache:` on `belongs_to :{}` of `{}` could not resolve parent table for `{}`", assoc.name, model.name, assoc.target_model),
            ));
            continue;
        };
        match pt.columns.iter().find(|c| c.name == col_name) {
            None => diags.push(diag_line(
                path,
                assoc.line,
                "E-MODEL-COUNTER-CACHE",
                format!("`counter_cache:` on `belongs_to :{}` of `{}` requires integer column `{col_name}` on parent table `{}`", assoc.name, model.name, pt.name),
            )),
            Some(c) if !matches!(c.col_type, SchemaColType::BigInt | SchemaColType::Int) => {
                diags.push(diag_line(
                    path,
                    assoc.line,
                    "E-MODEL-COUNTER-CACHE",
                    format!("`counter_cache:` column `{col_name}` on table `{}` must be an integer column", pt.name),
                ));
            }
            Some(_) => {}
        }
    }
}

fn validate_normalizes(
    path: &str,
    model: &ModelSpec,
    table: Option<&TableSpec>,
    diags: &mut Vec<Diagnostic>,
) {
    for norm in &model.normalizes {
        for col in &norm.columns {
            let is_string = if let Some(t) = table {
                match t.columns.iter().find(|c| c.name == *col) {
                    None => {
                        diags.push(diag_line(
                            path,
                            norm.line,
                            "E-MODEL-NORMALIZE",
                            format!("`normalizes` on model `{}` references unknown column `{col}` on table `{}`", model.name, model.table),
                        ));
                        continue;
                    }
                    Some(c) => c.col_type.to_scalar_type() == ScalarType::String,
                }
            } else {
                true
            };
            if let Err(msg) = crate::emit_normalizes::lower_normalize_expr(&norm.param_name, &norm.expr_source, is_string) {
                diags.push(diag_line(
                    path,
                    norm.line,
                    "E-MODEL-NORMALIZE",
                    format!("`normalizes :{col}` on model `{}`: {msg}", model.name),
                ));
            }
        }
    }
}

fn validate_nested_attrs(
    path: &str,
    model: &ModelSpec,
    model_map: &BTreeMap<&str, &ModelSpec>,
    diags: &mut Vec<Diagnostic>,
) {
    let mut seen = BTreeSet::new();
    for na in &model.nested_attributes {
        if !seen.insert(na.assoc_name.as_str()) {
            diags.push(diag_line(
                path,
                na.line,
                "E-MODEL-NESTED",
                format!("duplicate `accepts_nested_attributes_for :{}` on model `{}`", na.assoc_name, model.name),
            ));
        }
        if na.limit == Some(0) {
            diags.push(diag_line(
                path,
                na.line,
                "E-MODEL-NESTED",
                format!("`accepts_nested_attributes_for :{}` on model `{}` requires `limit:` >= 1", na.assoc_name, model.name),
            ));
        }
        let Some(assoc) = model.find_assoc(&na.assoc_name) else {
            diags.push(diag_line(
                path,
                na.line,
                "E-MODEL-NESTED",
                format!("`accepts_nested_attributes_for :{}` on model `{}` references undeclared association", na.assoc_name, model.name),
            ));
            continue;
        };
        if !matches!(assoc.kind, AssocKind::HasMany | AssocKind::HasOne) {
            diags.push(diag_line(
                path,
                na.line,
                "E-MODEL-NESTED",
                format!("`accepts_nested_attributes_for :{}` on model `{}` requires a `has_many` or `has_one` association", na.assoc_name, model.name),
            ));
        }
        if let Some(RejectIfSpec::Method(ref mname)) = na.reject_if {
            let on_parent = model.methods.iter().any(|m| !m.is_class && m.name == *mname);
            let on_child = model_map
                .get(assoc.target_model.as_str())
                .is_some_and(|cm| cm.methods.iter().any(|m| !m.is_class && m.name == *mname));
            if !on_parent && !on_child {
                diags.push(diag_line(
                    path,
                    na.line,
                    "E-MODEL-NESTED",
                    format!("`accepts_nested_attributes_for :{}` on model `{}` references unknown `reject_if:` method `{mname}`", na.assoc_name, model.name),
                ));
            }
        }
    }
}

fn validate_locking_column(
    path: &str,
    model: &ModelSpec,
    table: Option<&TableSpec>,
    diags: &mut Vec<Diagnostic>,
) {
    let Some(ref col) = model.locking_column else { return };
    let Some(t) = table else { return };
    match t.columns.iter().find(|c| c.name == *col) {
        None => diags.push(diag_line(
            path,
            model.line,
            "E-MODEL-LOCK",
            format!("`locking_column :{col}` on model `{}` references missing column on table `{}`", model.name, model.table),
        )),
        Some(c) if !matches!(c.col_type, SchemaColType::BigInt | SchemaColType::Int) => {
            diags.push(diag_line(
                path,
                model.line,
                "E-MODEL-LOCK",
                format!("`locking_column :{col}` on model `{}` must be an integer column", model.name),
            ));
        }
        Some(_) => {}
    }
}
