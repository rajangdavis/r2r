//! Lowering for tracked model records (`VarType::TrackedModelRow`), dirty queries, mutations, and persistence.

use crate::emit::body::split_call_args;
use crate::emit::body_model_writes::coerce_col_value;
use crate::emit::body_sql_expr::{lower_expr, strip_outer_parens, unwrap_parens, Expr, SqlLowerCtx, VarType};
use crate::reader::model::to_snake;
use crate::reader::model_ext::{constant_path_name, enum_predicate_fn, find_model};
use r2r_core::types::ScalarType;
use r2r_sql::{model_table, rust_field_ident, table_to_record_fields, RecordFieldSpec, SqlAdapter};
use std::collections::BTreeMap;

const ERR_500: &str = "(axum::http::StatusCode::INTERNAL_SERVER_ERROR, axum::Json(serde_json::json!({ \"error\": e }))).into_response()";
const ERR_ABORTED_422: &str = "(axum::http::StatusCode::UNPROCESSABLE_ENTITY, [(axum::http::header::CONTENT_TYPE, \"application/json\")], \"{\\\"error\\\":\\\"aborted\\\"}\").into_response()";

/// Sanitize a column name into the method slug emitted on `<Model>Tracked`.
pub(crate) fn method_slug(col: &str) -> String {
    let mut out: String = col
        .chars()
        .map(|ch| if ch.is_ascii_alphanumeric() || ch == '_' { ch } else { '_' })
        .collect();
    if out.chars().next().is_some_and(|c| c.is_ascii_digit()) {
        out.insert(0, '_');
    }
    out
}

/// Sanitize a column name into the `DIRTY_<UPPER>` bitmask constant name.
pub(crate) fn dirty_const_name(col: &str) -> String {
    let upper: String = col
        .chars()
        .map(|ch| if ch.is_ascii_alphanumeric() { ch.to_ascii_uppercase() } else { '_' })
        .collect();
    format!("DIRTY_{upper}")
}

fn is_mutating_tracked_op(name: &str) -> bool {
    name.ends_with('=')
        || name.starts_with("restore_")
        || matches!(
            name,
            "save" | "save!" | "update" | "update!" | "destroy" | "destroy!"
                | "save_with_nested" | "save_with_nested!"
                | "commit_changes" | "clear_changes_information"
        )
}

struct MutCallFinder<'a> {
    target: &'a str,
    found: bool,
}

impl<'pr> ruby_prism::Visit<'pr> for MutCallFinder<'_> {
    fn visit_call_node(&mut self, node: &ruby_prism::CallNode<'pr>) {
        if self.found {
            return;
        }
        if let Some(recv) = node.receiver() {
            let unwrapped = unwrap_parens(&recv);
            let r = unwrapped.as_ref().unwrap_or(&recv);
            if let Some(lv) = r.as_local_variable_read_node() {
                if lv.name().as_slice() == self.target.as_bytes() {
                    if let Ok(op) = std::str::from_utf8(node.name().as_slice()) {
                        if is_mutating_tracked_op(op) {
                            self.found = true;
                            return;
                        }
                    }
                }
            }
        }
        ruby_prism::visit_call_node(self, node);
    }
}

/// Return true if any statement in `nodes` calls a mutating tracked method on local `name`.
pub(crate) fn has_mutating_method_call(nodes: &[ruby_prism::Node<'_>], name: &str) -> bool {
    let mut finder = MutCallFinder { target: name, found: false };
    nodes.iter().any(|n| {
        ruby_prism::Visit::visit(&mut finder, n);
        finder.found
    })
}

/// Return true if any statement in `nodes` mutates `name` before a top-level rebinding of `name`.
pub(crate) fn has_mutating_method_call_before_rebind(
    nodes: &[ruby_prism::Node<'_>],
    name: &str,
) -> bool {
    let mut finder = MutCallFinder { target: name, found: false };
    for n in nodes {
        if n.as_local_variable_write_node()
            .is_some_and(|w| w.name().as_slice() == name.as_bytes())
        {
            return false;
        }
        ruby_prism::Visit::visit(&mut finder, n);
        if finder.found {
            return true;
        }
    }
    false
}

fn is_model_new_node(node: &ruby_prism::Node<'_>) -> bool {
    let unwrapped = unwrap_parens(node);
    let n = unwrapped.as_ref().unwrap_or(node);
    let Some(call) = n.as_call_node() else { return false };
    call.name().as_slice() == b"new"
        && call.receiver().and_then(|r| constant_path_name(&r)).is_some()
}

fn model_fields(ctx: &SqlLowerCtx<'_>, model_name: &str) -> Option<Vec<RecordFieldSpec>> {
    let m = ctx.ir.sql.models.iter().find(|m| m.name == model_name)?;
    let tbl = model_table(m, ctx.ir.sql.schema.as_ref())?;
    Some(table_to_record_fields(tbl))
}

/// Lower class calls `Model.track(row)` and `Model.track_new(row)`.
pub(crate) fn try_lower_model_track_class_call(
    ctx: &mut SqlLowerCtx<'_>,
    call: &ruby_prism::CallNode<'_>,
    env: &BTreeMap<String, VarType>,
) -> Option<Expr> {
    if call.block().is_some() {
        return None;
    }
    let op = std::str::from_utf8(call.name().as_slice()).ok()?;
    if !matches!(op, "track" | "track_new") {
        return None;
    }
    let cname = constant_path_name(&call.receiver()?)?;
    let model = find_model(&ctx.ir.sql, &cname)?;
    let (pos, kw) = split_call_args(call)?;
    if pos.len() != 1 || !kw.is_empty() {
        return None;
    }
    let row = lower_expr(ctx, &pos[0], env)?;
    let VarType::ModelRow { model: ref row_model, assoc: None } = row.ty else {
        return None;
    };
    if row_model != &model.name {
        return None;
    }
    let method = if op == "track_new" { "track_new" } else { "track" };
    Some(Expr {
        code: format!("({}).{method}()", row.code),
        ty: VarType::TrackedModelRow { model: model.name.clone() },
        is_str_lit: false,
    })
}

/// Lower `.track`, `.track_new`, dirty-tracking queries, field reads, and persistence expressions.
pub(crate) fn try_lower_dirty_expr(
    ctx: &mut SqlLowerCtx<'_>,
    recv: &Expr,
    recv_node: &ruby_prism::Node<'_>,
    op: &str,
    call: &ruby_prism::CallNode<'_>,
    env: &BTreeMap<String, VarType>,
) -> Option<Expr> {
    if call.block().is_some() {
        return None;
    }
    match &recv.ty {
        VarType::ModelRow { model, assoc: None } if call.arguments().is_none() => match op {
            "track" => {
                let mfn = if is_model_new_node(recv_node) { "track_new" } else { "track" };
                Some(Expr {
                    code: format!("({}).{mfn}()", recv.code),
                    ty: VarType::TrackedModelRow { model: model.clone() },
                    is_str_lit: false,
                })
            }
            "track_new" => Some(Expr {
                code: format!("({}).track_new()", recv.code),
                ty: VarType::TrackedModelRow { model: model.clone() },
                is_str_lit: false,
            }),
            _ => None,
        },
        VarType::TrackedModelRow { model } => {
            if matches!(op, "save" | "save!" | "update" | "update!" | "destroy" | "destroy!") {
                return try_lower_tracked_persist(ctx, recv, model, op, call, env);
            }
            if call.arguments().is_some() {
                return None;
            }
            lower_tracked_zero_arg_expr(ctx, recv, model, op)
        }
        _ => None,
    }
}

fn lower_tracked_zero_arg_expr(
    ctx: &SqlLowerCtx<'_>,
    recv: &Expr,
    model: &str,
    op: &str,
) -> Option<Expr> {
    let r = &recv.code;
    match op {
        "changed?" => return Some(Expr { code: format!("({r}).is_changed()"), ty: VarType::Scalar(ScalarType::Bool), is_str_lit: false }),
        "persisted?" => return Some(Expr { code: format!("({r}).is_persisted()"), ty: VarType::Scalar(ScalarType::Bool), is_str_lit: false }),
        "dirty_bits" => return Some(Expr { code: format!("({r}).dirty_bits()"), ty: VarType::U64, is_str_lit: false }),
        "saved_bits" => return Some(Expr { code: format!("({r}).saved_bits()"), ty: VarType::U64, is_str_lit: false }),
        "changed_columns" => return Some(Expr {
            code: format!("({r}).changed_columns().into_iter().map(str::to_string).collect::<Vec<String>>()"),
            ty: VarType::ListScalar(ScalarType::String),
            is_str_lit: false,
        }),
        "changes" => return Some(Expr { code: format!("serde_json::json!(({r}).changes())"), ty: VarType::JsonValue, is_str_lit: false }),
        "previous_changes" | "saved_changes" => return Some(Expr {
            code: format!("serde_json::json!(({r}).previous_changes())"),
            ty: VarType::JsonValue,
            is_str_lit: false,
        }),
        _ => {}
    }
    let fields = model_fields(ctx, model)?;
    if let Some(col) = op.strip_suffix("_changed?") {
        let f = fields.iter().find(|f| f.name == col)?;
        let slug = method_slug(&f.name);
        return Some(Expr { code: format!("({r}).{slug}_changed()"), ty: VarType::Scalar(ScalarType::Bool), is_str_lit: false });
    }
    if let Some(col) = op.strip_suffix("_was") {
        let f = fields.iter().find(|f| f.name == col)?;
        let slug = method_slug(&f.name);
        let ty = if f.optional { VarType::OptScalar(f.ty) } else { VarType::Scalar(f.ty) };
        return Some(Expr { code: format!("({r}).{slug}_was().clone()"), ty, is_str_lit: false });
    }
    if let Some(col) = op.strip_suffix("_change") {
        let f = fields.iter().find(|f| f.name == col)?;
        let slug = method_slug(&f.name);
        return Some(Expr { code: format!("serde_json::json!(({r}).{slug}_change())"), ty: VarType::JsonValue, is_str_lit: false });
    }
    if let Some(col) = op.strip_prefix("saved_change_to_").and_then(|s| s.strip_suffix('?')) {
        let f = fields.iter().find(|f| f.name == col)?;
        let slug = method_slug(&f.name);
        return Some(Expr { code: format!("({r}).saved_change_to_{slug}()"), ty: VarType::Scalar(ScalarType::Bool), is_str_lit: false });
    }
    if let Some(col) = op.strip_suffix("_before_last_save") {
        let f = fields.iter().find(|f| f.name == col)?;
        let slug = method_slug(&f.name);
        let code = if f.optional {
            format!("({r}).{slug}_before_last_save().cloned().flatten()")
        } else {
            format!("({r}).{slug}_before_last_save().cloned()")
        };
        return Some(Expr { code, ty: VarType::OptScalar(f.ty), is_str_lit: false });
    }
    if let Some(base) = op.strip_suffix('?') {
        if let Some(pred) = enum_predicate_fn(&ctx.ir.sql, model, base) {
            return Some(Expr { code: format!("({r}).record.{pred}()"), ty: VarType::Scalar(ScalarType::Bool), is_str_lit: false });
        }
    }
    if let Some(f) = fields.iter().find(|f| f.name == op) {
        let ty = if f.optional { VarType::OptScalar(f.ty) } else { VarType::Scalar(f.ty) };
        let rf = rust_field_ident(&f.name);
        let code = if op == "type" {
            format!("({r}).record.{rf}.clone()")
        } else {
            format!("({r}).record.{rf}")
        };
        return Some(Expr { code, ty, is_str_lit: false });
    }
    None
}

fn format_tracked_persist_call(
    ctx: &SqlLowerCtx<'_>,
    fn_prefix: &str,
    slug: &str,
    target_mut: &str,
    bang: bool,
) -> Option<Expr> {
    let adapter = ctx.ir.sql.database.as_ref()?.adapter;
    let raw_call = if ctx.in_tx {
        match adapter {
            SqlAdapter::Sqlite => format!(
                "crate::model_methods::{fn_prefix}_tracked_{slug}_in_tx(__tx, {target_mut}, &mut __post_commit, &mut __post_rollback)"
            ),
            SqlAdapter::Mysql | SqlAdapter::Postgres => format!(
                "crate::model_methods::{fn_prefix}_tracked_{slug}_in_tx(&mut *__tx, {target_mut}, &mut __post_commit, &mut __post_rollback).await"
            ),
        }
    } else {
        format!("crate::model_methods::{fn_prefix}_tracked_{slug}(&db, {target_mut}).await")
    };
    let stale_409 = crate::emit::body_model_r2::stale_object_409_expr();
    let (code, ty) = if ctx.in_tx {
        if bang {
            (format!("match {raw_call} {{ Ok(()) => {{}} Err(e) => return Err(e.to_string()) }}"), VarType::Unit)
        } else {
            (
                format!("match {raw_call} {{ Ok(()) => true, Err(crate::db::LifecycleError::Invalid(_)) | Err(crate::db::LifecycleError::Halted) => false, Err(e @ crate::db::LifecycleError::StaleObject {{ .. }}) => return Err(e.to_string()), Err(crate::db::LifecycleError::Failed(e)) => return Err(e) }}"),
                VarType::Scalar(ScalarType::Bool),
            )
        }
    } else if bang {
        (
            format!("match {raw_call} {{ Ok(()) => {{}} Err(crate::db::LifecycleError::Invalid(errs)) => return (axum::http::StatusCode::UNPROCESSABLE_ENTITY, [(axum::http::header::CONTENT_TYPE, \"application/json\")], errs.to_json()).into_response(), Err(crate::db::LifecycleError::Halted) => return {ERR_ABORTED_422}, Err(crate::db::LifecycleError::StaleObject {{ model, id, expected_version }}) => return {stale_409}, Err(crate::db::LifecycleError::Failed(e)) => return {ERR_500} }}"),
            VarType::Unit,
        )
    } else {
        (
            format!("match {raw_call} {{ Ok(()) => true, Err(crate::db::LifecycleError::Invalid(_)) | Err(crate::db::LifecycleError::Halted) => false, Err(crate::db::LifecycleError::StaleObject {{ model, id, expected_version }}) => return {stale_409}, Err(crate::db::LifecycleError::Failed(e)) => return {ERR_500} }}"),
            VarType::Scalar(ScalarType::Bool),
        )
    };
    Some(Expr { code, ty, is_str_lit: false })
}

/// Lower `rec.save`, `rec.save!`, `rec.update(...)`, `rec.update!(...)`, `rec.destroy`, `rec.destroy!`.
pub(crate) fn try_lower_tracked_persist(
    ctx: &mut SqlLowerCtx<'_>,
    recv: &Expr,
    model_name: &str,
    op: &str,
    call: &ruby_prism::CallNode<'_>,
    env: &BTreeMap<String, VarType>,
) -> Option<Expr> {
    if call.block().is_some() || ctx.ir.sql.database.is_none() {
        return None;
    }
    let model = ctx.ir.sql.models.iter().find(|m| m.name == model_name)?;
    let slug = to_snake(&model.rust_name());
    let recv_clean = strip_outer_parens(&recv.code);
    match op {
        "save" | "save!" => {
            if call.arguments().is_some() {
                return None;
            }
            ctx.uses_db = true;
            let target = format!("&mut {recv_clean}");
            format_tracked_persist_call(ctx, "save", &slug, &target, op == "save!")
        }
        "destroy" | "destroy!" => {
            if call.arguments().is_some() {
                return None;
            }
            ctx.uses_db = true;
            let target = format!("&mut {recv_clean}");
            format_tracked_persist_call(ctx, "destroy", &slug, &target, op == "destroy!")
        }
        "update" | "update!" => {
            let (pos, kw) = split_call_args(call)?;
            if !pos.is_empty() {
                return None;
            }
            let fields = model_fields(ctx, model_name)?;
            let mut setters = String::new();
            for (col, vnode) in &kw {
                let f = fields.iter().find(|f| &f.name == col)?;
                let val = coerce_col_value(ctx, model_name, vnode, f, env)?;
                let cslug = method_slug(&f.name);
                setters.push_str(&format!("__r2r_rec.set_{cslug}({val}); "));
            }
            ctx.uses_db = true;
            let save = format_tracked_persist_call(ctx, "save", &slug, "__r2r_rec", op == "update!")?;
            Some(Expr {
                code: format!("{{ let __r2r_rec = &mut {recv_clean}; {setters}{} }}", save.code),
                ty: save.ty,
                is_str_lit: false,
            })
        }
        _ => None,
    }
}

/// Lower mutating statements on `TrackedModelRow`: `rec.col = val`, `restore_*`, `commit_changes`, `save!`, `update!`, `destroy`.
pub(crate) fn try_lower_dirty_stmt(
    ctx: &mut SqlLowerCtx<'_>,
    call: &ruby_prism::CallNode<'_>,
    env: &BTreeMap<String, VarType>,
    pad: &str,
) -> Option<String> {
    if call.block().is_some() {
        return None;
    }
    let recv_node = call.receiver()?;
    let recv = lower_expr(ctx, &recv_node, env)?;
    let VarType::TrackedModelRow { ref model } = recv.ty else {
        return None;
    };
    let op = std::str::from_utf8(call.name().as_slice()).ok()?;
    let recv_clean = strip_outer_parens(&recv.code);
    if let Some(col) = op.strip_suffix('=') {
        let (pos, kw) = split_call_args(call)?;
        if pos.len() != 1 || !kw.is_empty() {
            return None;
        }
        let fields = model_fields(ctx, model)?;
        let f = fields.iter().find(|f| f.name == col)?;
        let val = coerce_col_value(ctx, model, &pos[0], f, env)?;
        let cslug = method_slug(&f.name);
        return Some(format!("{pad}{recv_clean}.set_{cslug}({val});\n"));
    }
    if matches!(op, "restore_attributes" | "commit_changes" | "clear_changes_information") {
        if call.arguments().is_some() {
            return None;
        }
        return Some(format!("{pad}{recv_clean}.{op}();\n"));
    }
    if let Some(col) = op.strip_prefix("restore_") {
        if call.arguments().is_some() {
            return None;
        }
        let fields = model_fields(ctx, model)?;
        let f = fields.iter().find(|f| f.name == col)?;
        let cslug = method_slug(&f.name);
        return Some(format!("{pad}{recv_clean}.restore_{cslug}();\n"));
    }
    if matches!(op, "save" | "save!" | "update" | "update!" | "destroy" | "destroy!") {
        let expr = try_lower_tracked_persist(ctx, &recv, model, op, call, env)?;
        if expr.ty == VarType::Unit {
            return Some(format!("{pad}{};\n", expr.code));
        }
        return Some(format!("{pad}let _ = {};\n", expr.code));
    }
    None
}
