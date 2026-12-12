use crate::emit::body_model::build_model_params_arg;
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
    } else {
        Some(format!(
            "match crate::db::{fn_name}(&db{tail_args}).await {{ Ok(v) => v, Err(e) => return {ERR_500} }}"
        ))
    }
}

/// Format one filter value, supporting CSV strings or `Vec<T>` lists for `FilterOp::InIds`.
pub(crate) fn coerce_filter_value(val: &Expr, op: FilterOp, ty: ScalarType) -> String {
    if op == FilterOp::InIds {
        if matches!(val.ty, VarType::ListScalar(_)) {
            return format!("{}.iter().map(|v| v.to_string()).collect::<Vec<_>>().join(\",\")", val.code);
        }
        return coerce_to_scalar(val, ScalarType::String);
    }
    coerce_to_scalar(val, ty)
}

fn coerce_opt_col(
    ctx: &mut SqlLowerCtx<'_>,
    vnode: &ruby_prism::Node<'_>,
    f: &RecordFieldSpec,
    env: &BTreeMap<String, VarType>,
) -> Option<String> {
    if f.optional {
        if vnode.as_nil_node().is_some() {
            return Some("None".to_string());
        }
        let expr = lower_expr(ctx, vnode, env)?;
        match expr.ty {
            VarType::Nil => Some("None".to_string()),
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
        Some(coerce_to_scalar(&expr, f.ty))
    }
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
                    let val = coerce_opt_col(ctx, &cv.value_node, &f, env)?;
                    inits.push(format!("{}: {val}", cv.column));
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
                if f.filter.op.is_unary() { continue; }
                if seen.insert(f.filter.param_name.clone()) {
                    let val = lower_expr(ctx, f.value_node.as_ref()?, env)?;
                    let c = coerce_filter_value(&val, f.filter.op, f.filter.ty);
                    inits.push(format!("{}: {c}", f.filter.param_name));
                }
            }
        }
        ModelQueryKind::UpdateAll { .. } => {
            for cv in &chain.col_values {
                let pname = format!("set_{}", cv.column);
                if seen.insert(pname.clone()) {
                    let f = model_field(ctx, &chain.model, &cv.column)?;
                    let val = coerce_opt_col(ctx, &cv.value_node, &f, env)?;
                    inits.push(format!("{pname}: {val}"));
                }
            }
            for f in &chain.filters {
                if f.filter.op.is_unary() { continue; }
                if seen.insert(f.filter.param_name.clone()) {
                    let val = lower_expr(ctx, f.value_node.as_ref()?, env)?;
                    let c = coerce_filter_value(&val, f.filter.op, f.filter.ty);
                    inits.push(format!("{}: {c}", f.filter.param_name));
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
        | ModelQueryKind::DeleteAll { .. }
        | ModelQueryKind::Destroy => VarType::U64,
        _ => return None,
    };
    let p = build_model_params_arg(ctx, fn_name, chain, env)?;
    let code = format_model_call(ctx, fn_name, &p)?;
    Some(Expr { code, ty, is_str_lit: false })
}
