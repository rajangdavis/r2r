//! Wave R2a lowering: `normalizes` query filters, recursive `Preload`, `find_each`/`in_batches`,
//! `reset_counters`, `save_with_nested!`, and HTTP `409 Conflict` stale-object mapping.

use crate::emit::body::{safe_local_ident, split_call_args};
use crate::emit::body_model::build_model_params_arg;
use crate::emit::body_model_dirty::method_slug;
use crate::emit::body_model_writes::{coerce_filter_value, format_model_call};
use crate::emit::body_sql::{lower_block, DeferredQuery};
use crate::emit::body_sql_expr::{
    coerce_to_scalar, lower_expr, strip_outer_parens, Expr, SqlLowerCtx, VarType,
};
use crate::reader::model::{find_model_query, to_pascal, to_snake, ParsedModelChain};
use crate::reader::model_ext::{constant_path_name, enum_predicate_fn, find_model};
use crate::reader::model_r2::parse_find_batch_call;
use r2r_core::prism_util;
use r2r_core::types::ScalarType;
use r2r_sql::{
    model_primary_key, model_table, rust_field_ident, table_to_record_fields, AssocKind,
    FilterOp, IncludeNode, ModelQueryKind,
};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

const ERR_500: &str = "(axum::http::StatusCode::INTERNAL_SERVER_ERROR, axum::Json(serde_json::json!({ \"error\": e }))).into_response()";
const ERR_ABORTED_422: &str = "(axum::http::StatusCode::UNPROCESSABLE_ENTITY, [(axum::http::header::CONTENT_TYPE, \"application/json\")], \"{\\\"error\\\":\\\"aborted\\\"}\").into_response()";

/// Shared HTTP `409 Conflict` JSON response builder for `LifecycleError::StaleObject`.
pub(crate) fn stale_object_409_expr() -> &'static str {
    "(axum::http::StatusCode::CONFLICT, axum::Json(serde_json::json!({ \"error\": \"stale_object\", \"model\": model, \"id\": id, \"expected_version\": expected_version }))).into_response()"
}

/// Extract a symbol/string-keyed map from a Ruby `HashNode` or `KeywordHashNode`.
pub(crate) fn extract_hash_map<'a>(
    node: &ruby_prism::Node<'a>,
) -> Option<BTreeMap<String, ruby_prism::Node<'a>>> {
    let elems: Vec<ruby_prism::Node<'a>> = if let Some(h) = node.as_hash_node() {
        h.elements().iter().collect()
    } else if let Some(kh) = node.as_keyword_hash_node() {
        kh.elements().iter().collect()
    } else {
        return None;
    };
    let mut map = BTreeMap::new();
    for e in elems {
        let assoc = e.as_assoc_node()?;
        map.insert(prism_util::as_symbol_or_string(&assoc.key())?, assoc.value());
    }
    Some(map)
}

/// Wrap `Eq`/`Ne` filter values with `crate::db::<Model>::normalize_<col>*` when declared.
pub(crate) fn maybe_normalize_filter_val(
    ctx: &SqlLowerCtx<'_>,
    model_name: &str,
    table_alias: Option<&str>,
    col: &str,
    op: FilterOp,
    coerced_val: String,
    ty: ScalarType,
) -> String {
    if !matches!(op, FilterOp::Eq | FilterOp::Ne) {
        return coerced_val;
    }
    let target_model = match table_alias {
        Some(tbl) => ctx.ir.sql.models.iter().find(|m| m.table == tbl),
        None => ctx.ir.sql.models.iter().find(|m| m.name == model_name),
    };
    let Some(m) = target_model else { return coerced_val; };
    if !m.normalizes.iter().any(|n| n.columns.iter().any(|c| c == col)) {
        return coerced_val;
    }
    let mrust = m.rust_name();
    let slug = method_slug(col);
    if ty == ScalarType::String {
        return format!("crate::db::{mrust}::normalize_{slug}_str(&({coerced_val}))");
    }
    let optional = model_table(m, ctx.ir.sql.schema.as_ref())
        .and_then(|t| t.columns.iter().find(|c| c.name == col))
        .is_some_and(|c| c.nullable);
    if optional {
        format!("crate::db::{mrust}::normalize_{slug}(Some({coerced_val})).unwrap_or({coerced_val})")
    } else {
        format!("crate::db::{mrust}::normalize_{slug}({coerced_val})")
    }
}

/// Lower `ModelQueryKind::Preload` params and return `VarType::ListPreloadRow`.
pub(crate) fn lower_preload_call(
    ctx: &mut SqlLowerCtx<'_>,
    fn_name: &str,
    chain: &ParsedModelChain<'_>,
    env: &BTreeMap<String, VarType>,
) -> Option<(String, VarType)> {
    let params = build_model_params_arg(ctx, fn_name, chain, env)?;
    Some((
        params,
        VarType::ListPreloadRow {
            model: chain.model.clone(),
            fn_name: fn_name.to_string(),
            path: Vec::new(),
        },
    ))
}

fn find_preload_children<'a>(nodes: &'a [IncludeNode], path: &[String]) -> Option<&'a [IncludeNode]> {
    let mut cur = nodes;
    for seg in path {
        let found = cur.iter().find(|n| n.assoc == *seg)?;
        cur = &found.children;
    }
    Some(cur)
}

/// Lower field, enum predicate, and association reads on `ModelRow`, `OptModelRow`, and `PreloadRow`.
pub(crate) fn try_lower_model_or_preload_member(
    ctx: &SqlLowerCtx<'_>,
    recv: &Expr,
    field_name: &str,
) -> Option<Expr> {
    match &recv.ty {
        VarType::ModelRow { model, assoc } => {
            let m = ctx.ir.sql.models.iter().find(|m| m.name == *model)?;
            if let (true, Some(base)) = (assoc.is_none(), field_name.strip_suffix('?')) {
                if let Some(pred) = enum_predicate_fn(&ctx.ir.sql, model, base) {
                    return Some(Expr {
                        code: format!("{}.{}()", recv.code, pred),
                        ty: VarType::Scalar(ScalarType::Bool),
                        is_str_lit: false,
                    });
                }
            }
            if let Some(tbl) = model_table(m, ctx.ir.sql.schema.as_ref()) {
                if let Some(f) = table_to_record_fields(tbl).into_iter().find(|f| f.name == field_name) {
                    let ty = if f.optional { VarType::OptScalar(f.ty) } else { VarType::Scalar(f.ty) };
                    let rf = rust_field_ident(field_name);
                    let code = if field_name == "type" { format!("{}.{rf}.clone()", recv.code) } else { format!("{}.{rf}", recv.code) };
                    return Some(Expr { code, ty, is_str_lit: false });
                }
            }
            if assoc.as_deref() == Some(field_name) {
                let a = m.find_assoc(field_name)?;
                let ty = match a.kind {
                    AssocKind::BelongsTo => VarType::ModelRow { model: a.target_model.clone(), assoc: None },
                    AssocKind::HasMany => VarType::ListModelRow { model: a.target_model.clone(), assoc: None },
                    AssocKind::HasOne => VarType::OptModelRow { model: a.target_model.clone(), assoc: None },
                };
                return Some(Expr { code: format!("{}.{field_name}", recv.code), ty, is_str_lit: false });
            }
            None
        }
        VarType::OptModelRow { model, assoc } => {
            if let (true, Some(base)) = (assoc.is_none(), field_name.strip_suffix('?')) {
                if let Some(pred) = enum_predicate_fn(&ctx.ir.sql, model, base) {
                    return Some(Expr {
                        code: format!("{}.as_ref().map(|r| r.{}()).unwrap_or(false)", recv.code, pred),
                        ty: VarType::Scalar(ScalarType::Bool),
                        is_str_lit: false,
                    });
                }
            }
            None
        }
        VarType::PreloadRow { model, fn_name, path } => {
            let m = ctx.ir.sql.models.iter().find(|m| m.name == *model)?;
            if let Some(tbl) = model_table(m, ctx.ir.sql.schema.as_ref()) {
                if let Some(f) = table_to_record_fields(tbl).into_iter().find(|f| f.name == field_name) {
                    let ty = if f.optional { VarType::OptScalar(f.ty) } else { VarType::Scalar(f.ty) };
                    let rf = rust_field_ident(field_name);
                    let code = if field_name == "type" { format!("{}.{rf}.clone()", recv.code) } else { format!("{}.{rf}", recv.code) };
                    return Some(Expr { code, ty, is_str_lit: false });
                }
            }
            let mq = ctx.ir.sql.model_queries.iter().find(|q| q.fn_name == *fn_name)?;
            let ModelQueryKind::Preload { includes, .. } = &mq.kind else { return None; };
            let children = find_preload_children(includes, path)?;
            let inc = children.iter().find(|n| n.assoc == field_name)?;
            let a = m.find_assoc(field_name)?;
            let mut child_path = path.clone();
            child_path.push(field_name.to_string());
            let has_nested = !inc.children.is_empty();
            let fk_opt = model_table(m, ctx.ir.sql.schema.as_ref())
                .and_then(|t| t.columns.iter().find(|c| c.name == a.foreign_key))
                .is_some_and(|c| c.nullable);
            let ty = match a.kind {
                AssocKind::HasMany if has_nested => VarType::ListPreloadRow {
                    model: a.target_model.clone(),
                    fn_name: fn_name.clone(),
                    path: child_path,
                },
                AssocKind::HasMany => VarType::ListModelRow { model: a.target_model.clone(), assoc: None },
                AssocKind::BelongsTo if !fk_opt && has_nested => VarType::PreloadRow {
                    model: a.target_model.clone(),
                    fn_name: fn_name.clone(),
                    path: child_path,
                },
                AssocKind::BelongsTo if !fk_opt => VarType::ModelRow { model: a.target_model.clone(), assoc: None },
                AssocKind::BelongsTo | AssocKind::HasOne => VarType::OptModelRow { model: a.target_model.clone(), assoc: None },
            };
            let rf = rust_field_ident(field_name);
            Some(Expr { code: format!("{}.{rf}", recv.code), ty, is_str_lit: false })
        }
        _ => None,
    }
}

/// Lower `Model[.where(...)].find_each(...) do |r| ... end` and `.in_batches(...) do |b| ... end`.
pub(crate) fn try_lower_find_batch_stmt<'a>(
    ctx: &mut SqlLowerCtx<'_>,
    call: &ruby_prism::CallNode<'a>,
    env: &BTreeMap<String, VarType>,
    _deferred: &mut BTreeMap<String, DeferredQuery<'a>>,
    indent: usize,
) -> Option<String> {
    if ctx.ir.sql.database.is_none() {
        return None;
    }
    let chain = parse_find_batch_call(call, &ctx.ir.sql).ok()??;
    let mq = find_model_query(&ctx.ir.sql, &chain.model, &chain.kind)?;
    let fn_name = mq.fn_name.clone();
    let model = ctx.ir.sql.models.iter().find(|m| m.name == chain.model)?;
    let tbl = model_table(model, ctx.ir.sql.schema.as_ref())?;
    let (pk_col, pk_ty) = model_primary_key(tbl);
    let pk_nullable = tbl.columns.iter().find(|c| c.name == pk_col).is_some_and(|c| c.nullable);
    let pk_rf = rust_field_ident(pk_col);
    let pk_rust = pk_ty.as_rust();

    let block = call.block()?.as_block_node()?;
    let bparams = block.parameters()?.as_block_parameters_node()?.parameters()?;
    let pnode = bparams.requireds().iter().next()?.as_required_parameter_node()?;
    let pname = std::str::from_utf8(pnode.name().as_slice()).ok()?.to_string();
    let pident = safe_local_ident(&pname);
    let stmts: Vec<_> = block.body()?.as_statements_node()?.body().iter().collect();

    let batch_size_code = match &chain.batch_size {
        Some(n) => coerce_to_scalar(&lower_expr(ctx, n, env)?, ScalarType::I64),
        None => "1000_i64".to_string(),
    };
    let init_after_id = match (&chain.batch_start, pk_ty) {
        (Some(n), ScalarType::I64 | ScalarType::I32) => {
            format!("({}).saturating_sub(1)", coerce_to_scalar(&lower_expr(ctx, n, env)?, pk_ty))
        }
        (Some(n), _) => coerce_to_scalar(&lower_expr(ctx, n, env)?, pk_ty),
        (None, ScalarType::I32) => "0_i32".to_string(),
        (None, ScalarType::I64) => "0_i64".to_string(),
        (None, ScalarType::String) => "String::new()".to_string(),
        (None, ScalarType::F64) => "0.0_f64".to_string(),
        (None, ScalarType::Bool) => "false".to_string(),
    };
    let finish_code = match &chain.batch_finish {
        Some(n) => Some(coerce_to_scalar(&lower_expr(ctx, n, env)?, pk_ty)),
        None => None,
    };

    let mut seen = BTreeSet::new();
    let mut filter_lets = String::new();
    let mut param_inits = Vec::new();
    let pad = " ".repeat(indent);
    for f in &chain.filters {
        if f.filter.op.binds_no_param() { continue; }
        if seen.insert(f.filter.param_name.clone()) {
            let val = lower_expr(ctx, f.value_node.as_ref()?, env)?;
            let c = coerce_filter_value(&val, f.filter.op, f.filter.ty);
            let c = maybe_normalize_filter_val(ctx, &chain.model, f.filter.table_alias.as_deref(), &f.filter.column, f.filter.op, c, f.filter.ty);
            let lvar = format!("__fb_{}", f.filter.param_name);
            let _ = writeln!(filter_lets, "{pad}    let {lvar} = {c};");
            param_inits.push(format!("{}: {lvar}.clone()", f.filter.param_name));
        }
    }
    for ea in &chain.expr_args {
        if seen.insert(ea.param_name.clone()) {
            let val = lower_expr(ctx, &ea.value_node, env)?;
            let c = coerce_to_scalar(&val, ea.ty);
            let lvar = format!("__fb_{}", ea.param_name);
            let _ = writeln!(filter_lets, "{pad}    let {lvar} = {c};");
            param_inits.push(format!("{}: {lvar}.clone()", ea.param_name));
        }
    }
    param_inits.push("after_id: __after_id.clone()".to_string());
    if finish_code.is_some() {
        param_inits.push("finish: __finish.clone()".to_string());
    }
    param_inits.push("batch_size: __batch_size".to_string());

    ctx.uses_db = true;
    let params_arg = format!(", &crate::db::{}Params {{ {} }}", to_pascal(&fn_name), param_inits.join(", "));
    let fetch_call = format_model_call(ctx, &fn_name, &params_arg)?;

    let is_in_batches = call.name().as_slice() == b"in_batches";
    let mut inner_env = env.clone();
    if is_in_batches {
        inner_env.insert(pname, VarType::ListModelRow { model: chain.model.clone(), assoc: None });
    } else {
        inner_env.insert(pname, VarType::ModelRow { model: chain.model.clone(), assoc: None });
    }
    let mut inner_def = BTreeMap::new();
    let body_indent = if is_in_batches { indent + 8 } else { indent + 12 };
    let body_code = lower_block(ctx, &stmts, &mut inner_env, &mut inner_def, body_indent, false)?;

    let last_pk_expr = if pk_nullable {
        format!("__last.{pk_rf}.clone().unwrap_or_default()")
    } else {
        format!("__last.{pk_rf}.clone()")
    };
    let mut out = String::new();
    let _ = writeln!(out, "{pad}{{");
    let _ = writeln!(out, "{pad}    let __batch_size: i64 = ({batch_size_code}).max(1);");
    let _ = writeln!(out, "{pad}    let mut __after_id: {pk_rust} = {init_after_id};");
    if let Some(fin) = finish_code {
        let _ = writeln!(out, "{pad}    let __finish: {pk_rust} = {fin};");
    }
    out.push_str(&filter_lets);
    let _ = writeln!(out, "{pad}    loop {{");
    let _ = writeln!(out, "{pad}        let __batch = {fetch_call};");
    let _ = writeln!(out, "{pad}        if __batch.is_empty() {{ break; }}");
    let _ = writeln!(out, "{pad}        let __batch_len = __batch.len();");
    let _ = writeln!(out, "{pad}        if let Some(__last) = __batch.last() {{ __after_id = {last_pk_expr}; }}");
    if is_in_batches {
        let _ = writeln!(out, "{pad}        let {pident} = __batch;");
        out.push_str(&body_code);
    } else {
        let _ = writeln!(out, "{pad}        for {pident} in __batch {{");
        out.push_str(&body_code);
        let _ = writeln!(out, "{pad}        }}");
    }
    let _ = writeln!(out, "{pad}        if __batch_len < (__batch_size as usize) {{ break; }}");
    let _ = writeln!(out, "{pad}    }}");
    let _ = writeln!(out, "{pad}}}");
    Some(out)
}

fn lower_nested_items_expr(
    ctx: &mut SqlLowerCtx<'_>,
    parent_model: &r2r_sql::ModelSpec,
    assoc_name: &str,
    items_node: &ruby_prism::Node<'_>,
    env: &BTreeMap<String, VarType>,
) -> Option<String> {
    let assoc = parent_model.find_assoc(assoc_name)?;
    let child_model = ctx.ir.sql.models.iter().find(|m| m.name == assoc.target_model)?;
    let child_tbl = model_table(child_model, ctx.ir.sql.schema.as_ref())?;
    let child_fields = table_to_record_fields(child_tbl);
    let (child_pk, child_pk_ty) = model_primary_key(child_tbl);
    let dto_ty = format!("crate::db::{}{}NestedAttr", parent_model.rust_name(), to_pascal(assoc_name));

    if let Some(arr) = items_node.as_array_node() {
        let mut elems = Vec::new();
        for elem in arr.elements().iter() {
            let hmap = extract_hash_map(&elem)?;
            let mut inits = Vec::new();
            let id_init = match hmap.get("id") {
                None => "None".to_string(),
                Some(vn) if vn.as_nil_node().is_some() => "None".to_string(),
                Some(vn) => {
                    let e = lower_expr(ctx, vn, env)?;
                    match e.ty {
                        VarType::Nil => "None".to_string(),
                        VarType::OptScalar(sc) if sc == child_pk_ty => {
                            if sc == ScalarType::String { format!("({}).clone()", e.code) } else { e.code }
                        }
                        _ => format!("Some({})", coerce_to_scalar(&e, child_pk_ty)),
                    }
                }
            };
            inits.push(format!("id: {id_init}"));
            let destroy_init = match hmap.get("_destroy") {
                None => "false".to_string(),
                Some(vn) => coerce_to_scalar(&lower_expr(ctx, vn, env)?, ScalarType::Bool),
            };
            inits.push(format!("_destroy: {destroy_init}"));
            for f in &child_fields {
                if f.name == child_pk || f.name == assoc.foreign_key { continue; }
                let rf = rust_field_ident(&f.name);
                let val_init = match hmap.get(&f.name) {
                    None => "None".to_string(),
                    Some(vn) if vn.as_nil_node().is_some() => "None".to_string(),
                    Some(vn) => {
                        let e = lower_expr(ctx, vn, env)?;
                        match e.ty {
                            VarType::Nil => "None".to_string(),
                            VarType::OptScalar(sc) if sc == f.ty => {
                                if sc == ScalarType::String { format!("({}).clone()", e.code) } else { e.code }
                            }
                            _ => format!("Some({})", coerce_to_scalar(&e, f.ty)),
                        }
                    }
                };
                inits.push(format!("{rf}: {val_init}"));
            }
            elems.push(format!("{dto_ty} {{ {} }}", inits.join(", ")));
        }
        return Some(format!("let __r2r_nested_items: Vec<{dto_ty}> = vec![{}];", elems.join(", ")));
    }

    let expr = lower_expr(ctx, items_node, env)?;
    match expr.ty {
        VarType::Scalar(ScalarType::String) | VarType::OptScalar(ScalarType::String) => {
            let s = coerce_to_scalar(&expr, ScalarType::String);
            Some(format!(
                "let __r2r_nested_items: Vec<{dto_ty}> = match serde_json::from_str(&({s})) {{ Ok(v) => v, Err(e) => return (axum::http::StatusCode::UNPROCESSABLE_ENTITY, axum::Json(serde_json::json!({{ \"error\": format!(\"invalid nested attributes: {{e}}\") }}))).into_response() }};"
            ))
        }
        VarType::JsonValue => Some(format!(
            "let __r2r_nested_items: Vec<{dto_ty}> = match serde_json::from_value(({}).clone()) {{ Ok(v) => v, Err(e) => return (axum::http::StatusCode::UNPROCESSABLE_ENTITY, axum::Json(serde_json::json!({{ \"error\": format!(\"invalid nested attributes: {{e}}\") }}))).into_response() }};",
            expr.code
        )),
        _ => None,
    }
}

/// Lower `Model.reset_counters(id, :assoc)` and `rec.save_with_nested[!](:assoc, items)`.
pub(crate) fn try_lower_r2_call(
    ctx: &mut SqlLowerCtx<'_>,
    call: &ruby_prism::CallNode<'_>,
    env: &BTreeMap<String, VarType>,
) -> Option<Expr> {
    if call.block().is_some() || ctx.ir.sql.database.is_none() {
        return None;
    }
    let op = std::str::from_utf8(call.name().as_slice()).ok()?;
    let recv_node = call.receiver()?;
    if op == "reset_counters" {
        let cname = constant_path_name(&recv_node)?;
        let parent = find_model(&ctx.ir.sql, &cname)?;
        let (pos, kw) = split_call_args(call)?;
        if pos.len() != 2 || !kw.is_empty() { return None; }
        let assoc_name = prism_util::as_symbol_or_string(&pos[1])?;
        let ptbl = model_table(parent, ctx.ir.sql.schema.as_ref())?;
        let (pk_col, pk_ty) = model_primary_key(ptbl);
        let pk_nullable = ptbl.columns.iter().find(|c| c.name == pk_col).is_some_and(|c| c.nullable);
        let id_expr = lower_expr(ctx, &pos[0], env)?;
        let id_val = coerce_to_scalar(&id_expr, pk_ty);
        let id_arg = if pk_nullable {
            format!("Some({id_val})")
        } else if pk_ty == ScalarType::String {
            format!("&({id_val})")
        } else {
            id_val
        };
        let fn_name = format!("reset_counters_{}_{}", to_snake(&parent.rust_name()), method_slug(&assoc_name));
        ctx.uses_db = true;
        let code = format_model_call(ctx, &fn_name, &format!(", {id_arg}"))?;
        return Some(Expr { code, ty: VarType::U64, is_str_lit: false });
    }
    if matches!(op, "save_with_nested" | "save_with_nested!") {
        let recv = lower_expr(ctx, &recv_node, env)?;
        let VarType::TrackedModelRow { ref model } = recv.ty else { return None; };
        let parent = ctx.ir.sql.models.iter().find(|m| m.name == *model)?;
        let (pos, kw) = split_call_args(call)?;
        if pos.len() != 2 || !kw.is_empty() { return None; }
        let assoc_name = prism_util::as_symbol_or_string(&pos[0])?;
        if !parent.nested_attributes.iter().any(|na| na.assoc_name == assoc_name) {
            return None;
        }
        let items_setup = lower_nested_items_expr(ctx, parent, &assoc_name, &pos[1], env)?;
        let fn_name = format!("save_with_nested_{}_{}", to_snake(&parent.rust_name()), method_slug(&assoc_name));
        let recv_clean = strip_outer_parens(&recv.code);
        let stale_409 = stale_object_409_expr();
        ctx.uses_db = true;
        let bang = op == "save_with_nested!";
        let raw_call = format!("crate::db::{fn_name}(&db, &mut {recv_clean}, &__r2r_nested_items).await");
        let (match_code, ty) = if bang {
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
        return Some(Expr {
            code: format!("{{ {items_setup} {match_code} }}"),
            ty,
            is_str_lit: false,
        });
    }
    None
}
