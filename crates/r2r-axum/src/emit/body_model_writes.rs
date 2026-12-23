use crate::emit::body_model::build_model_params_arg;
use crate::emit::body_model_r2::maybe_normalize_filter_val;
use crate::emit::body_sql_expr::{coerce_to_scalar, lower_expr, Expr, SqlLowerCtx, VarType};
use crate::reader::model::{to_pascal, ParsedModelChain};
use r2r_core::types::ScalarType;
use r2r_sql::{
    model_primary_key, model_table, table_to_record_fields, AggregateFn, FilterOp,
    ModelQueryKind, RecordFieldSpec, SqlAdapter,
};
use std::collections::{BTreeMap, BTreeSet};

const ERR_500: &str = "(axum::http::StatusCode::INTERNAL_SERVER_ERROR, axum::Json(serde_json::json!({ \"error\": e }))).into_response()";

/// Format a `crate::db::<fn>` call respecting `ctx.in_tx` and the configured SQL adapter.
pub(crate) fn format_model_call(
    ctx: &SqlLowerCtx<'_>,
    fn_name: &str,
    tail_args: &str,
) -> Option<String> {
    if ctx.in_tx {
        match ctx.ir.sql.database.as_ref()?.adapter {
            SqlAdapter::Sqlite => Some(format!("crate::db::{fn_name}_on_conn(__tx{tail_args})?")),
            SqlAdapter::Mysql | SqlAdapter::Postgres => {
                Some(format!("crate::db::{fn_name}_on_tx(&mut *__tx{tail_args}).await?"))
            }
        }
    } else if ctx.in_model_method {
        Some(format!("crate::db::{fn_name}(&db{tail_args}).await?"))
    } else if ctx.in_role_value_block {
        Some(format!(
            "match crate::db::{fn_name}(&db{tail_args}).await {{ Ok(v) => v, Err(e) => return Err({ERR_500}) }}"
        ))
    } else {
        Some(format!(
            "match crate::db::{fn_name}(&db{tail_args}).await {{ Ok(v) => v, Err(e) => return {ERR_500} }}"
        ))
    }
}

pub(crate) fn is_digested_col(ctx: &SqlLowerCtx<'_>, model_name: &str, col: &str) -> bool {
    ctx.ir.sql.models.iter()
        .find(|m| m.name == model_name)
        .is_some_and(|m| r2r_sql::model_digests_for(m, col).is_some())
}

pub(crate) fn is_digested_filter_col(
    ctx: &SqlLowerCtx<'_>, model_name: &str, table_alias: Option<&str>, col: &str,
) -> bool {
    let Some(m) = ctx.ir.sql.models.iter().find(|m| m.name == model_name) else { return false; };
    if table_alias.is_some_and(|tbl| tbl != m.table) { return false; }
    r2r_sql::model_digests_for(m, col).is_some()
}

/// Format one filter value, supporting CSV strings, `Vec<T>` lists, and `SecretString` on digested columns.
pub(crate) fn coerce_filter_value_for_col(
    val: &Expr, op: FilterOp, ty: ScalarType, digested: bool,
) -> String {
    if digested && ty == ScalarType::String && op != FilterOp::InIds {
        match val.ty {
            VarType::Secret(r2r_core::types::SecretKind::String) => {
                return format!("({}).as_str().to_string()", val.code);
            }
            VarType::OptSecret(r2r_core::types::SecretKind::String) => {
                return format!("({}).as_ref().map(|s| s.as_str().to_string()).unwrap_or_default()", val.code);
            }
            _ => {}
        }
    }
    if op == FilterOp::InIds {
        if matches!(val.ty, VarType::ListScalar(_)) {
            return format!("{}.iter().map(|v| v.to_string()).collect::<Vec<_>>().join(\",\")", val.code);
        }
        return coerce_to_scalar(val, ScalarType::String);
    }
    coerce_to_scalar(val, ty)
}

/// Format one filter value, supporting CSV strings or `Vec<T>` lists for `FilterOp::InIds`.
pub(crate) fn coerce_filter_value(val: &Expr, op: FilterOp, ty: ScalarType) -> String {
    coerce_filter_value_for_col(val, op, ty, false)
}

pub(crate) fn coerce_opt_col_with_digest(
    ctx: &mut SqlLowerCtx<'_>,
    vnode: &ruby_prism::Node<'_>,
    f: &RecordFieldSpec,
    env: &BTreeMap<String, VarType>,
    digested: bool,
) -> Option<String> {
    if f.optional {
        if vnode.as_nil_node().is_some() {
            return Some("None".to_string());
        }
        let expr = lower_expr(ctx, vnode, env)?;
        match expr.ty {
            VarType::Nil => Some("None".to_string()),
            VarType::Secret(r2r_core::types::SecretKind::String) if digested && f.ty == ScalarType::String => {
                Some(format!("Some(({}).as_str().to_string())", expr.code))
            }
            VarType::OptSecret(r2r_core::types::SecretKind::String) if digested && f.ty == ScalarType::String => {
                Some(format!("({}).as_ref().map(|s| s.as_str().to_string())", expr.code))
            }
            VarType::OptScalar(sc) if sc == f.ty => {
                if sc == ScalarType::String {
                    Some(format!("({}).clone()", expr.code))
                } else {
                    Some(expr.code)
                }
            }
            VarType::OptScalar(sc) => {
                let inner = Expr { code: "v".to_string(), ty: VarType::Scalar(sc), is_str_lit: false };
                Some(format!("({}).map(|v| {})", expr.code, coerce_to_scalar(&inner, f.ty)))
            }
            _ => Some(format!("Some({})", coerce_to_scalar(&expr, f.ty))),
        }
    } else {
        let expr = lower_expr(ctx, vnode, env)?;
        if digested && f.ty == ScalarType::String {
            match expr.ty {
                VarType::Secret(r2r_core::types::SecretKind::String) => {
                    return Some(format!("({}).as_str().to_string()", expr.code));
                }
                VarType::OptSecret(r2r_core::types::SecretKind::String) => {
                    return Some(format!("({}).as_ref().map(|s| s.as_str().to_string()).unwrap_or_default()", expr.code));
                }
                _ => {}
            }
        }
        Some(coerce_to_scalar(&expr, f.ty))
    }
}

pub(crate) fn coerce_col_value(
    ctx: &mut SqlLowerCtx<'_>,
    model_name: &str,
    vnode: &ruby_prism::Node<'_>,
    f: &RecordFieldSpec,
    env: &BTreeMap<String, VarType>,
) -> Option<String> {
    let digested = is_digested_col(ctx, model_name, &f.name);
    coerce_opt_col_with_digest(ctx, vnode, f, env, digested)
}

fn model_field(ctx: &SqlLowerCtx<'_>, model_name: &str, col: &str) -> Option<RecordFieldSpec> {
    let m = ctx.ir.sql.models.iter().find(|m| m.name == model_name)?;
    let tbl = model_table(m, ctx.ir.sql.schema.as_ref())?;
    table_to_record_fields(tbl).into_iter().find(|f| f.name == col)
}

/// Build the `, &crate::db::<Fn>Params { ... }` argument snippet for extended write kinds.
pub(crate) fn build_ext_model_params_arg(
    ctx: &mut SqlLowerCtx<'_>,
    fn_name: &str,
    chain: &ParsedModelChain<'_>,
    env: &BTreeMap<String, VarType>,
) -> Option<String> {
    let (mut seen, mut inits) = (BTreeSet::new(), Vec::new());
    match &chain.kind {
        ModelQueryKind::Destroy => {
            let m = ctx.ir.sql.models.iter().find(|m| m.name == chain.model)?;
            let (_, pk_ty) = model_primary_key(model_table(m, ctx.ir.sql.schema.as_ref())?);
            let id_expr = lower_expr(ctx, chain.find_id.as_ref()?, env)?;
            inits.push(format!("id: {}", coerce_to_scalar(&id_expr, pk_ty)));
        }
        ModelQueryKind::Insert { .. } => {
            for cv in &chain.col_values {
                if seen.insert(cv.column.clone()) {
                    let f = model_field(ctx, &chain.model, &cv.column)?;
                    let val = coerce_col_value(ctx, &chain.model, &cv.value_node, &f, env)?;
                    inits.push(format!("{}: {val}", cv.column));
                }
            }
            for (column, qfn) in before_create_queries(ctx.ir, &chain.model) {
                if seen.insert(column.clone()) {
                    inits.push(format!("{column}: {}", before_create_call(ctx, &qfn)));
                }
            }
        }
        ModelQueryKind::InsertFrom { .. } => {
            for ip in &chain.insert_params {
                if seen.insert(ip.param_name.clone()) {
                    let val = lower_expr(ctx, &ip.value_node, env)?;
                    inits.push(format!("{}: {}", ip.param_name, coerce_to_scalar(&val, ip.ty)));
                }
            }
            for f in &chain.filters {
                if f.filter.op.binds_no_param() { continue; }
                if seen.insert(f.filter.param_name.clone()) {
                    let val = lower_expr(ctx, f.value_node.as_ref()?, env)?;
                    let dig = is_digested_filter_col(ctx, &chain.model, f.filter.table_alias.as_deref(), &f.filter.column);
                    let c = coerce_filter_value_for_col(&val, f.filter.op, f.filter.ty, dig);
                    let c = maybe_normalize_filter_val(ctx, &chain.model, f.filter.table_alias.as_deref(), &f.filter.column, f.filter.op, c, f.filter.ty);
                    inits.push(format!("{}: {c}", f.filter.param_name));
                }
            }
            for ea in &chain.expr_args {
                if seen.insert(ea.param_name.clone()) {
                    let val = lower_expr(ctx, &ea.value_node, env)?;
                    inits.push(format!("{}: {}", ea.param_name, coerce_to_scalar(&val, ea.ty)));
                }
            }
        }
        ModelQueryKind::UpdateAll { .. } => {
            for cv in &chain.col_values {
                let pname = format!("set_{}", cv.column);
                if seen.insert(pname.clone()) {
                    let f = model_field(ctx, &chain.model, &cv.column)?;
                    let val = coerce_col_value(ctx, &chain.model, &cv.value_node, &f, env)?;
                    inits.push(format!("{pname}: {val}"));
                }
            }
            for f in &chain.filters {
                if f.filter.op.binds_no_param() { continue; }
                if seen.insert(f.filter.param_name.clone()) {
                    let val = lower_expr(ctx, f.value_node.as_ref()?, env)?;
                    let dig = is_digested_filter_col(ctx, &chain.model, f.filter.table_alias.as_deref(), &f.filter.column);
                    let c = coerce_filter_value_for_col(&val, f.filter.op, f.filter.ty, dig);
                    let c = maybe_normalize_filter_val(ctx, &chain.model, f.filter.table_alias.as_deref(), &f.filter.column, f.filter.op, c, f.filter.ty);
                    inits.push(format!("{}: {c}", f.filter.param_name));
                }
            }
            for ea in &chain.expr_args {
                if seen.insert(ea.param_name.clone()) {
                    let val = lower_expr(ctx, &ea.value_node, env)?;
                    inits.push(format!("{}: {}", ea.param_name, coerce_to_scalar(&val, ea.ty)));
                }
            }
        }
        ModelQueryKind::Becomes { .. } => {
            for f in &chain.filters {
                if f.filter.op.binds_no_param() { continue; }
                if seen.insert(f.filter.param_name.clone()) {
                    let val = lower_expr(ctx, f.value_node.as_ref()?, env)?;
                    let dig = is_digested_filter_col(ctx, &chain.model, f.filter.table_alias.as_deref(), &f.filter.column);
                    let c = coerce_filter_value_for_col(&val, f.filter.op, f.filter.ty, dig);
                    let c = maybe_normalize_filter_val(ctx, &chain.model, f.filter.table_alias.as_deref(), &f.filter.column, f.filter.op, c, f.filter.ty);
                    inits.push(format!("{}: {c}", f.filter.param_name));
                }
            }
            for ea in &chain.expr_args {
                if seen.insert(ea.param_name.clone()) {
                    let val = lower_expr(ctx, &ea.value_node, env)?;
                    inits.push(format!("{}: {}", ea.param_name, coerce_to_scalar(&val, ea.ty)));
                }
            }
        }
        _ => return None,
    }
    if inits.is_empty() {
        Some(String::new())
    } else {
        Some(format!(", &crate::db::{}Params {{ {} }}", to_pascal(fn_name), inits.join(", ")))
    }
}

/// Lower extended read (`Exists`, `First`, `Pick`, `Pluck`, `Aggregate`) and write
/// (`Insert`, `InsertFrom`, `UpdateAll`, `DeleteAll`, `Destroy`) model chains.
pub(crate) fn try_lower_ext_model_chain(
    ctx: &mut SqlLowerCtx<'_>,
    fn_name: &str,
    chain: &ParsedModelChain<'_>,
    env: &BTreeMap<String, VarType>,
) -> Option<Expr> {
    let ty = match &chain.kind {
        ModelQueryKind::Exists { .. } => VarType::Scalar(ScalarType::Bool),
        ModelQueryKind::First { bang, .. } => {
            if *bang {
                VarType::ModelRow { model: chain.model.clone(), assoc: None }
            } else {
                VarType::OptModelRow { model: chain.model.clone(), assoc: None }
            }
        }
        ModelQueryKind::Pick { column, .. } => {
            let f = model_field(ctx, &chain.model, column)?;
            VarType::OptScalar(f.ty)
        }
        ModelQueryKind::Pluck { column, .. } => {
            let f = model_field(ctx, &chain.model, column)?;
            VarType::ListScalar(f.ty)
        }
        ModelQueryKind::Aggregate { func, column, .. } => {
            let f = model_field(ctx, &chain.model, column)?;
            let agg_ty = match (*func, f.ty) {
                (AggregateFn::Avg, _) | (_, ScalarType::F64) => ScalarType::F64,
                (_, ScalarType::I64 | ScalarType::I32) => ScalarType::I64,
                (_, ScalarType::Bool) => ScalarType::Bool,
                (_, ScalarType::String) => ScalarType::String,
            };
            VarType::OptScalar(agg_ty)
        }
        ModelQueryKind::Insert { returning_col, on_duplicate_skip, .. } => {
            if let Some(rc) = returning_col {
                let f = model_field(ctx, &chain.model, rc)?;
                if *on_duplicate_skip || f.optional {
                    VarType::OptScalar(f.ty)
                } else {
                    VarType::Scalar(f.ty)
                }
            } else {
                VarType::U64
            }
        }
        ModelQueryKind::InsertFrom { .. }
        | ModelQueryKind::UpdateAll { .. }
        | ModelQueryKind::Becomes { .. }
        | ModelQueryKind::DeleteAll { .. }
        | ModelQueryKind::Destroy => VarType::U64,
        _ => return None,
    };
    let p = build_model_params_arg(ctx, fn_name, chain, env)?;
    let code = format_model_call(ctx, fn_name, &p)?;
    let code = wrap_lifecycle_callbacks(ctx, chain, &ty, &code, env)?;
    Some(Expr { code, ty, is_str_lit: false })
}

fn before_create_queries(
    ir: &crate::ir::AxumIr, model_name: &str,
) -> Vec<(String, String)> {
    use crate::reader::model_ext::{before_create_injection, before_create_query_name};
    let Some(model) = ir.sql.models.iter().find(|m| m.name == model_name) else { return Vec::new(); };
    let mut out = Vec::new();
    for cb in &model.callbacks {
        if cb.kind != r2r_sql::CallbackKind::BeforeCreate { continue; }
        let Some((column, _)) = cb.body_source.as_deref().and_then(before_create_injection) else { continue; };
        out.push((column.clone(), before_create_query_name(model, &column)));
    }
    out
}

fn before_create_call(ctx: &SqlLowerCtx<'_>, qfn: &str) -> String {
    if ctx.in_tx {
        match ctx.ir.sql.database.as_ref().map(|d| d.adapter) {
            Some(SqlAdapter::Mysql | SqlAdapter::Postgres) => format!("crate::db::{qfn}_on_tx(&mut *__tx).await?"),
            _ => format!("crate::db::{qfn}_on_conn(__tx)?"),
        }
    } else if ctx.in_model_method {
        format!("crate::db::{qfn}(&db).await?")
    } else if ctx.in_role_value_block {
        format!("match crate::db::{qfn}(&db).await {{ Ok(v) => v, Err(e) => return Err({ERR_500}) }}")
    } else {
        format!("match crate::db::{qfn}(&db).await {{ Ok(v) => v, Err(e) => return {ERR_500} }}")
    }
}

fn emit_in_tx_chain_cb(ctx: &SqlLowerCtx<'_>, model: &r2r_sql::ModelSpec, ci: usize, id_expr: &str, out: &mut String) {
    let fn_base = crate::emit::model_callbacks::in_tx_cb_fn_name(model, ci);
    if ctx.in_tx {
        match ctx.ir.sql.database.as_ref().map(|d| d.adapter) {
            Some(SqlAdapter::Mysql | SqlAdapter::Postgres) => {
                out.push_str(&format!("crate::model_methods::{fn_base}_on_tx(&mut *__tx, {id_expr}).await?; "));
            }
            _ => out.push_str(&format!("crate::model_methods::{fn_base}_on_conn(__tx, {id_expr})?; ")),
        }
    } else if ctx.in_model_method {
        out.push_str(&format!("crate::model_methods::{fn_base}(&db, {id_expr}).await?; "));
    } else if ctx.in_role_value_block {
        out.push_str(&format!("if let Err(e) = crate::model_methods::{fn_base}(&db, {id_expr}).await {{ return Err({ERR_500}); }} "));
    } else {
        out.push_str(&format!("if let Err(e) = crate::model_methods::{fn_base}(&db, {id_expr}).await {{ return {ERR_500}; }} "));
    }
}

fn wrap_lifecycle_callbacks(
    ctx: &mut SqlLowerCtx<'_>, chain: &ParsedModelChain<'_>, ty: &VarType, code: &str,
    env: &BTreeMap<String, VarType>,
) -> Option<String> {
    use crate::emit::model_callbacks::{
        callback_pruned_by_write_mask, is_db_callback, post_commit_variant, post_rollback_variant,
    };
    use r2r_sql::{callback_matches_event, CallbackEvent, CallbackKind};
    let model = ctx.ir.sql.models.iter().find(|m| m.name == chain.model)?;
    let model_idx = crate::emit::model_behavior::model_index(&ctx.ir.sql, &chain.model);
    let mut before_fire = String::new();
    let mut after_fire = String::new();
    match &chain.kind {
        ModelQueryKind::Insert { .. } => {
            let id_expr = match ty {
                VarType::OptScalar(_) => "__r2r_id".to_string(),
                VarType::Scalar(ScalarType::I64) => "Some(__r2r_id)".to_string(),
                _ => "None".to_string(),
            };
            for (ci, cb) in model.callbacks.iter().enumerate() {
                if !is_db_callback(ctx.ir, model, cb) { continue; }
                if matches!(cb.kind, CallbackKind::BeforeSave | CallbackKind::BeforeCreate) {
                    emit_in_tx_chain_cb(ctx, model, ci, "None", &mut before_fire);
                } else if matches!(cb.kind, CallbackKind::AfterCreate | CallbackKind::AfterSave) {
                    emit_in_tx_chain_cb(ctx, model, ci, &id_expr, &mut after_fire);
                } else if cb.kind.is_post_commit() && callback_matches_event(cb, CallbackEvent::Create) {
                    let var = post_commit_variant(model_idx, ci);
                    if ctx.in_tx {
                        after_fire.push_str(&format!("__post_commit.push(crate::model_methods::PostCommit::{var}({id_expr}, u64::MAX)); "));
                    } else if ctx.in_model_method {
                        after_fire.push_str(&format!("crate::model_methods::run_post_commit(&db, crate::model_methods::PostCommit::{var}({id_expr}, u64::MAX)).await?; "));
                    } else {
                        after_fire.push_str(&format!("if let Err(e) = crate::model_methods::run_post_commit(&db, crate::model_methods::PostCommit::{var}({id_expr}, u64::MAX)).await {{ return {ERR_500}; }} "));
                    }
                } else if ctx.in_tx && cb.kind.is_post_rollback() && callback_matches_event(cb, CallbackEvent::Create) {
                    let var = post_rollback_variant(model_idx, ci);
                    after_fire.push_str(&format!("__post_rollback.push(crate::model_methods::PostRollback::{var}({id_expr}, u64::MAX)); "));
                }
            }
            if before_fire.is_empty() && after_fire.is_empty() { return Some(code.to_string()); }
            Some(format!("{{ {before_fire}let __r2r_id = {code}; {after_fire}__r2r_id }}"))
        }
        ModelQueryKind::UpdateAll { set_columns, touch_updated_at, .. } => {
            let fields = model_table(model, ctx.ir.sql.schema.as_ref()).map(table_to_record_fields).unwrap_or_default();
            let mut write_mask = 0u64;
            for col in set_columns {
                if let Some(idx) = fields.iter().position(|f| f.name == *col) {
                    if idx < 64 { write_mask |= 1u64 << idx; }
                }
            }
            if *touch_updated_at {
                if let Some(idx) = fields.iter().position(|f| f.name == "updated_at") {
                    if idx < 64 { write_mask |= 1u64 << idx; }
                }
            }
            for (ci, cb) in model.callbacks.iter().enumerate() {
                if !is_db_callback(ctx.ir, model, cb) || callback_pruned_by_write_mask(cb, &fields, write_mask) { continue; }
                if cb.kind.is_post_commit() && callback_matches_event(cb, CallbackEvent::Update) {
                    let var = post_commit_variant(model_idx, ci);
                    if ctx.in_tx {
                        after_fire.push_str(&format!("__post_commit.push(crate::model_methods::PostCommit::{var}(None, {write_mask:#x}u64)); "));
                    } else if ctx.in_model_method {
                        after_fire.push_str(&format!("crate::model_methods::run_post_commit(&db, crate::model_methods::PostCommit::{var}(None, {write_mask:#x}u64)).await?; "));
                    } else {
                        after_fire.push_str(&format!("if let Err(e) = crate::model_methods::run_post_commit(&db, crate::model_methods::PostCommit::{var}(None, {write_mask:#x}u64)).await {{ return {ERR_500}; }} "));
                    }
                } else if ctx.in_tx && cb.kind.is_post_rollback() && callback_matches_event(cb, CallbackEvent::Update) {
                    let var = post_rollback_variant(model_idx, ci);
                    after_fire.push_str(&format!("__post_rollback.push(crate::model_methods::PostRollback::{var}(None, {write_mask:#x}u64)); "));
                }
            }
            if after_fire.is_empty() { return Some(code.to_string()); }
            Some(format!("{{ let __r2r_id = {code}; {after_fire}__r2r_id }}"))
        }
        ModelQueryKind::Destroy => {
            let raw = lower_expr(ctx, chain.find_id.as_ref()?, env)?;
            let id_init = format!("Some({})", coerce_to_scalar(&raw, ScalarType::I64));
            for (ci, cb) in model.callbacks.iter().enumerate() {
                if !is_db_callback(ctx.ir, model, cb) { continue; }
                if cb.kind == CallbackKind::BeforeDestroy {
                    emit_in_tx_chain_cb(ctx, model, ci, "__r2r_cb_id", &mut before_fire);
                } else if cb.kind == CallbackKind::AfterDestroy {
                    emit_in_tx_chain_cb(ctx, model, ci, "__r2r_cb_id", &mut after_fire);
                } else if cb.kind.is_post_commit() && callback_matches_event(cb, CallbackEvent::Destroy) {
                    let var = post_commit_variant(model_idx, ci);
                    if ctx.in_tx {
                        after_fire.push_str(&format!("__post_commit.push(crate::model_methods::PostCommit::{var}(__r2r_cb_id, u64::MAX)); "));
                    } else if ctx.in_model_method {
                        after_fire.push_str(&format!("crate::model_methods::run_post_commit(&db, crate::model_methods::PostCommit::{var}(__r2r_cb_id, u64::MAX)).await?; "));
                    } else {
                        after_fire.push_str(&format!("if let Err(e) = crate::model_methods::run_post_commit(&db, crate::model_methods::PostCommit::{var}(__r2r_cb_id, u64::MAX)).await {{ return {ERR_500}; }} "));
                    }
                } else if ctx.in_tx && cb.kind.is_post_rollback() && callback_matches_event(cb, CallbackEvent::Destroy) {
                    let var = post_rollback_variant(model_idx, ci);
                    after_fire.push_str(&format!("__post_rollback.push(crate::model_methods::PostRollback::{var}(__r2r_cb_id, u64::MAX)); "));
                }
            }
            if before_fire.is_empty() && after_fire.is_empty() { return Some(code.to_string()); }
            Some(format!("{{ let __r2r_cb_id: Option<i64> = {id_init}; {before_fire}let __r2r_id = {code}; {after_fire}__r2r_id }}"))
        }
        _ => Some(code.to_string()),
    }
}
