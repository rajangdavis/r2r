//! Wave R2b-2a lowering for `connected_to(role: :reading | :writing) do ... end`
//! into async `crate::db::with_db_role(crate::db::DbRole::..., async { ... }).await` scopes.

use crate::emit::body_sql::{lower_block, lower_non_final_stmt, DeferredQuery};
use crate::emit::body_sql_expr::{
    lower_expr, lower_json_expr, strip_outer_parens, Expr, SqlLowerCtx, VarType,
};
use crate::reader::model_role::parse_connected_to_call;
use r2r_sql::DbRole;
use std::collections::BTreeMap;

fn role_path(role: DbRole) -> &'static str {
    match role {
        DbRole::Reading => "crate::db::DbRole::Reading",
        DbRole::Writing => "crate::db::DbRole::Writing",
    }
}

fn role_call_open(role: DbRole, prevent_writes: bool) -> String {
    let rp = role_path(role);
    if prevent_writes == (role == DbRole::Reading) {
        format!("crate::db::with_db_role({rp}, async {{")
    } else {
        format!("crate::db::with_db_role_opts({rp}, {prevent_writes}, async {{")
    }
}

fn lower_role_tail_expr(
    ctx: &mut SqlLowerCtx<'_>,
    node: &ruby_prism::Node<'_>,
    env: &BTreeMap<String, VarType>,
) -> Option<Expr> {
    if let Some(e) = lower_expr(ctx, node, env) {
        return Some(e);
    }
    if node.as_hash_node().is_some() || node.as_array_node().is_some() {
        let code = lower_json_expr(ctx, node, env)?;
        return Some(Expr { code, ty: VarType::JsonValue, is_str_lit: false });
    }
    None
}

/// Lower a response-producing `connected_to(role: ...) do ... end` as the final route statement.
pub(crate) fn try_lower_role_final<'a>(
    ctx: &mut SqlLowerCtx<'_>,
    call: &ruby_prism::CallNode<'a>,
    env: &mut BTreeMap<String, VarType>,
    _deferred: &mut BTreeMap<String, DeferredQuery<'a>>,
    indent: usize,
) -> Option<String> {
    if ctx.in_tx {
        return None;
    }
    let (role, prevent_writes) = parse_connected_to_call(call).ok()??;
    let block = call.block()?.as_block_node()?;
    let stmts: Vec<_> = block.body()?.as_statements_node()?.body().iter().collect();
    if stmts.is_empty() {
        return None;
    }
    ctx.uses_db = true;
    let prev_rvb = ctx.in_role_value_block;
    ctx.in_role_value_block = false;
    let mut block_env = env.clone();
    let mut block_def = BTreeMap::new();
    let body = lower_block(ctx, &stmts, &mut block_env, &mut block_def, indent + 4, true);
    ctx.in_role_value_block = prev_rvb;
    let body = body?;
    let pad = " ".repeat(indent);
    Some(format!(
        "{pad}{}\n{body}{pad}}}).await",
        role_call_open(role, prevent_writes),
    ))
}

/// Lower a value-producing `x = connected_to(role: ...) do ... end` expression.
pub(crate) fn try_lower_role_expr<'a>(
    ctx: &mut SqlLowerCtx<'_>,
    call: &ruby_prism::CallNode<'a>,
    env: &BTreeMap<String, VarType>,
) -> Option<Expr> {
    if ctx.in_tx {
        return None;
    }
    let (role, prevent_writes) = parse_connected_to_call(call).ok()??;
    let block = call.block()?.as_block_node()?;
    let stmts: Vec<_> = block.body()?.as_statements_node()?.body().iter().collect();
    if stmts.is_empty() {
        return None;
    }
    ctx.uses_db = true;
    let prev_rvb = ctx.in_role_value_block;
    ctx.in_role_value_block = true;
    let mut block_env = env.clone();
    let mut block_def = BTreeMap::new();
    let last_idx = stmts.len() - 1;
    let mut prefix = String::new();
    let mut failed = false;
    for i in 0..last_idx {
        match lower_non_final_stmt(ctx, &stmts[i], &stmts[i + 1..], &mut block_env, &mut block_def, 8) {
            Some(code) => {
                prefix.push_str(&code);
                if !code.is_empty() && !code.ends_with('\n') {
                    prefix.push('\n');
                }
            }
            None => {
                failed = true;
                break;
            }
        }
    }
    let tail = if failed {
        None
    } else {
        lower_role_tail_expr(ctx, &stmts[last_idx], &block_env)
    };
    ctx.in_role_value_block = prev_rvb;
    let tail = tail?;
    let err_ret = if prev_rvb { "return Err(__resp)" } else { "return __resp" };
    let tail_code = strip_outer_parens(&tail.code);
    let code = format!(
        "match {}\n{prefix}        Ok::<_, axum::response::Response>({tail_code})\n    }}).await {{ Ok(__v) => __v, Err(__resp) => {err_ret} }}",
        role_call_open(role, prevent_writes),
    );
    Some(Expr { code, ty: tail.ty, is_str_lit: false })
}

/// Lower a non-final `connected_to(role: ...) do ... end` statement.
pub(crate) fn try_lower_role_stmt<'a>(
    ctx: &mut SqlLowerCtx<'_>,
    call: &ruby_prism::CallNode<'a>,
    env: &mut BTreeMap<String, VarType>,
    indent: usize,
) -> Option<String> {
    if ctx.in_tx {
        return None;
    }
    let (role, prevent_writes) = parse_connected_to_call(call).ok()??;
    let block = call.block()?.as_block_node()?;
    let stmts: Vec<_> = block
        .body()
        .and_then(|b| b.as_statements_node())
        .map(|s| s.body().iter().collect())
        .unwrap_or_default();
    ctx.uses_db = true;
    let prev_rvb = ctx.in_role_value_block;
    ctx.in_role_value_block = true;
    let mut block_env = env.clone();
    let mut block_def = BTreeMap::new();
    let body = if stmts.is_empty() {
        Some(String::new())
    } else {
        lower_block(ctx, &stmts, &mut block_env, &mut block_def, indent + 4, false)
    };
    ctx.in_role_value_block = prev_rvb;
    let body = body?;
    let pad = " ".repeat(indent);
    let err_ret = if prev_rvb { "return Err(__resp)" } else { "return __resp" };
    Some(format!(
        "{pad}match {}\n{body}{pad}    Ok::<(), axum::response::Response>(())\n{pad}}}).await {{\n{pad}    Ok(()) => {{}}\n{pad}    Err(__resp) => {err_ret},\n{pad}}}\n",
        role_call_open(role, prevent_writes),
    ))
}
