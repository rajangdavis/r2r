use crate::emit::body::safe_local_ident;
use crate::emit::body_model::try_lower_model_expr;
use crate::emit::body_sql::{has_read_in, has_write_in};
use crate::emit::body_sql_expr::{
    extract_nil_check, lower_expr, lower_json_expr, strip_outer_parens, try_lower_db_call, Expr,
    SqlLowerCtx, VarType,
};
use crate::emit::body_sql_web::lower_cond_expr;
use r2r_sql::SqlAdapter;
use std::collections::BTreeMap;
use std::fmt::Write as _;

const ERR_500: &str = "(axum::http::StatusCode::INTERNAL_SERVER_ERROR, axum::Json(serde_json::json!({ \"error\": e }))).into_response()";

/// Return true when `call` is a `transaction do ... end` block with no receiver or arguments.
pub(crate) fn is_tx_call(call: &ruby_prism::CallNode<'_>) -> bool {
    call.receiver().is_none()
        && call.name().as_slice() == b"transaction"
        && call.arguments().is_none()
        && call.block().is_some()
}

/// Lower `raise` / `raise expr` inside a transaction block into a diverging `Err(...)` abort.
pub(crate) fn try_lower_raise_stmt(
    ctx: &mut SqlLowerCtx<'_>,
    call: &ruby_prism::CallNode<'_>,
    env: &BTreeMap<String, VarType>,
    pad: &str,
) -> Option<String> {
    if call.receiver().is_some() || call.name().as_slice() != b"raise" || call.block().is_some() {
        return None;
    }
    let msg_code = match call.arguments() {
        None => "\"transaction aborted\".to_string()".to_string(),
        Some(args) => {
            let list: Vec<_> = args.arguments().iter().collect();
            if list.len() != 1 {
                return None;
            }
            let expr = lower_expr(ctx, &list[0], env)?;
            if expr.is_str_lit {
                format!("{}.to_string()", expr.code)
            } else {
                format!("format!(\"{{}}\", {})", expr.code)
            }
        }
    };
    Some(format!("{pad}match Err::<std::convert::Infallible, String>({msg_code})? {{}}\n"))
}

fn is_raise_node(node: &ruby_prism::Node<'_>) -> bool {
    node.as_call_node().is_some_and(|c| {
        c.receiver().is_none() && c.name().as_slice() == b"raise" && c.block().is_some() == false
    })
}

fn lower_tx_tail_expr(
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

fn lower_tx_block_stmts(
    ctx: &mut SqlLowerCtx<'_>,
    stmts: &[ruby_prism::Node<'_>],
    env: &mut BTreeMap<String, VarType>,
    indent: usize,
    expect_value: bool,
) -> Option<(String, VarType, bool)> {
    if stmts.is_empty() {
        return Some((String::new(), VarType::Unit, false));
    }
    let mut out = String::new();
    let last_idx = stmts.len() - 1;
    for (idx, stmt) in stmts.iter().enumerate() {
        let is_last = idx == last_idx;
        let rest = &stmts[idx + 1..];
        if is_last && expect_value && !is_raise_node(stmt) && stmt.as_local_variable_write_node().is_none() && stmt.as_if_node().is_none() && stmt.as_unless_node().is_none() {
            if let Some(expr) = lower_tx_tail_expr(ctx, stmt, env) {
                let pad = " ".repeat(indent);
                let _ = writeln!(out, "{pad}Ok({})", strip_outer_parens(&expr.code));
                return Some((out, expr.ty, true));
            }
        }
        let (code, diverged) = lower_tx_stmt(ctx, stmt, rest, env, indent)?;
        out.push_str(&code);
        if is_last {
            return Some((out, VarType::Unit, diverged));
        }
    }
    Some((out, VarType::Unit, false))
}

fn lower_tx_stmt(
    ctx: &mut SqlLowerCtx<'_>,
    stmt: &ruby_prism::Node<'_>,
    rest: &[ruby_prism::Node<'_>],
    env: &mut BTreeMap<String, VarType>,
    indent: usize,
) -> Option<(String, bool)> {
    let pad = " ".repeat(indent);
    if let Some(lvar) = stmt.as_local_variable_write_node() {
        let name = std::str::from_utf8(lvar.name().as_slice()).ok()?.to_string();
        let expr = lower_tx_tail_expr(ctx, &lvar.value(), env)?;
        let ident = safe_local_ident(&name);
        let already_bound = env.contains_key(&name);
        env.insert(name.clone(), expr.ty);
        let rhs = strip_outer_parens(&expr.code);
        if already_bound {
            return Some((format!("{pad}{ident} = {rhs};\n"), false));
        }
        let rl = has_read_in(rest, &name);
        let wl = has_write_in(rest, &name) || crate::emit::body_model_dirty::has_mutating_method_call(rest, &name);
        let binding = if !rl && !wl { format!("_{ident}") } else if wl { format!("mut {ident}") } else { ident };
        return Some((format!("{pad}let {binding} = {rhs};\n"), false));
    }
    if let Some(if_node) = stmt.as_if_node() {
        return lower_tx_if(ctx, &if_node, rest, env, indent);
    }
    if let Some(unless_node) = stmt.as_unless_node() {
        let cond = lower_cond_expr(ctx, &unless_node.predicate(), env)?;
        let body_stmts: Vec<_> = unless_node.statements().map(|s| s.body().iter().collect()).unwrap_or_default();
        let mut body_env = env.clone();
        let (body_code, _, body_div) = lower_tx_block_stmts(ctx, &body_stmts, &mut body_env, indent + 4, false)?;
        let mut out = format!("{pad}if !({}) {{\n{body_code}{pad}}}", cond.code);
        if let Some(else_clause) = unless_node.else_clause() {
            let else_stmts: Vec<_> = else_clause.statements().map(|s| s.body().iter().collect()).unwrap_or_default();
            let mut else_env = env.clone();
            let (else_code, _, else_div) = lower_tx_block_stmts(ctx, &else_stmts, &mut else_env, indent + 4, false)?;
            let _ = writeln!(out, " else {{\n{else_code}{pad}}}");
            return Some((out, body_div && else_div));
        }
        out.push('\n');
        return Some((out, false));
    }
    if let Some(call) = stmt.as_call_node() {
        if let Some(raised) = try_lower_raise_stmt(ctx, &call, env, &pad) {
            return Some((raised, true));
        }
        if let Some(dirty) = crate::emit::body_model_dirty::try_lower_dirty_stmt(ctx, &call, env, &pad) {
            return Some((dirty, false));
        }
        if let Some(expr) = try_lower_db_call(ctx, &call, env).or_else(|| try_lower_model_expr(ctx, &call, env)) {
            return Some((format!("{pad}let _ = {};\n", expr.code), false));
        }
    }
    None
}

fn lower_tx_if(
    ctx: &mut SqlLowerCtx<'_>,
    if_node: &ruby_prism::IfNode<'_>,
    rest: &[ruby_prism::Node<'_>],
    env: &mut BTreeMap<String, VarType>,
    indent: usize,
) -> Option<(String, bool)> {
    let pad = " ".repeat(indent);
    let then_stmts: Vec<_> = if_node.statements().map(|s| s.body().iter().collect()).unwrap_or_default();
    if if_node.subsequent().is_none() && then_stmts.len() == 1 && is_raise_node(&then_stmts[0]) {
        if let Some((var_name, false)) = extract_nil_check(&if_node.predicate()) {
            if let Some(inner_ty) = env.get(&var_name).and_then(VarType::unwrap_optional) {
                let raised = try_lower_raise_stmt(ctx, &then_stmts[0].as_call_node()?, env, &format!("{pad}    "))?;
                let ident = safe_local_ident(&var_name);
                let bind = if has_read_in(rest, &var_name) { ident.clone() } else { format!("_{ident}") };
                env.insert(var_name, inner_ty);
                return Some((format!("{pad}let Some({bind}) = {ident} else {{\n{raised}{pad}}};\n"), false));
            }
        }
    }
    let cond = lower_cond_expr(ctx, &if_node.predicate(), env)?;
    let mut then_env = env.clone();
    let (then_code, _, then_div) = lower_tx_block_stmts(ctx, &then_stmts, &mut then_env, indent + 4, false)?;
    let mut out = format!("{pad}if {} {{\n{then_code}{pad}}}", strip_outer_parens(&cond.code));
    if let Some(sub) = if_node.subsequent() {
        if let Some(else_node) = sub.as_else_node() {
            let else_stmts: Vec<_> = else_node.statements().map(|s| s.body().iter().collect()).unwrap_or_default();
            let mut else_env = env.clone();
            let (else_code, _, else_div) = lower_tx_block_stmts(ctx, &else_stmts, &mut else_env, indent + 4, false)?;
            let _ = writeln!(out, " else {{\n{else_code}{pad}}}");
            return Some((out, then_div && else_div));
        } else if let Some(elsif_node) = sub.as_if_node() {
            let mut elsif_env = env.clone();
            let (elsif_code, elsif_div) = lower_tx_if(ctx, &elsif_node, rest, &mut elsif_env, indent)?;
            let _ = write!(out, " else {}", elsif_code.trim_start());
            return Some((out, then_div && elsif_div));
        }
        return None;
    }
    out.push('\n');
    Some((out, false))
}

fn wrap_tx_body(adapter: SqlAdapter, body: &str, is_unit: bool, indent: usize, callbacks: bool) -> String {
    let pad = " ".repeat(indent);
    let ret_ty = if is_unit { "Result<(), String>" } else { "Result<_, String>" };
    if callbacks {
        let flush = format!("{pad}            for __cb in __post_commit.drain(..) {{ if let Err(e) = crate::model_methods::run_post_commit(&db, __cb).await {{ return {ERR_500}; }} }}");
        let flush_rb = format!("{pad}            for __cb in __post_rollback.drain(..) {{ let _ = crate::model_methods::run_post_rollback(&db, __cb).await; }}");
        let mut out = String::new();
        let _ = writeln!(out, "{{");
        let _ = writeln!(out, "{pad}    let mut __post_commit: Vec<crate::model_methods::PostCommit> = Vec::new();");
        let _ = writeln!(out, "{pad}    let mut __post_rollback: Vec<crate::model_methods::PostRollback> = Vec::new();");
        match adapter {
            SqlAdapter::Sqlite => {
                let _ = writeln!(out, "{pad}    let __tx_out = match db.with_tx(|__tx| -> {ret_ty} {{");
                out.push_str(body);
                let _ = writeln!(out, "{pad}    }}) {{");
                let _ = writeln!(out, "{pad}        Ok(__v) => {{");
                let _ = writeln!(out, "{flush}");
                let _ = writeln!(out, "{pad}            __v");
                let _ = writeln!(out, "{pad}        }}");
                let _ = writeln!(out, "{pad}        Err(e) => {{");
                let _ = writeln!(out, "{flush_rb}");
                let _ = writeln!(out, "{pad}            return {ERR_500};");
                let _ = writeln!(out, "{pad}        }}");
                let _ = writeln!(out, "{pad}    }};");
                let _ = writeln!(out, "{pad}    __tx_out");
            }
            SqlAdapter::Mysql | SqlAdapter::Postgres => {
                let _ = writeln!(out, "{pad}    let __tx_out = match {{");
                let _ = writeln!(out, "{pad}        let mut __tx = match db.begin_tx().await {{ Ok(t) => t, Err(e) => return {ERR_500} }};");
                let _ = writeln!(out, "{pad}        let __tx_res: {ret_ty} = async {{");
                out.push_str(body);
                let _ = writeln!(out, "{pad}        }}.await;");
                let _ = writeln!(out, "{pad}        match __tx_res {{");
                let _ = writeln!(out, "{pad}            Ok(__v) => match __tx.commit().await {{");
                let _ = writeln!(out, "{pad}                Ok(()) => {{");
                let _ = writeln!(out, "{flush}");
                let _ = writeln!(out, "{pad}                    Ok(__v)");
                let _ = writeln!(out, "{pad}                }}");
                let _ = writeln!(out, "{pad}                Err(e) => Err(format!(\"tx commit: {{e}}\")),");
                let _ = writeln!(out, "{pad}            }},");
                let _ = writeln!(out, "{pad}            Err(__e) => {{ let _ = __tx.rollback().await; Err(__e) }}");
                let _ = writeln!(out, "{pad}        }}");
                let _ = writeln!(out, "{pad}    }} {{");
                let _ = writeln!(out, "{pad}        Ok(__v) => __v,");
                let _ = writeln!(out, "{pad}        Err(e) => {{");
                let _ = writeln!(out, "{flush_rb}");
                let _ = writeln!(out, "{pad}            return {ERR_500};");
                let _ = writeln!(out, "{pad}        }}");
                let _ = writeln!(out, "{pad}    }};");
                let _ = writeln!(out, "{pad}    __tx_out");
            }
        }
        let _ = writeln!(out, "{pad}}}");
        return out;
    }
    match adapter {
        SqlAdapter::Sqlite => {
            let ok_arm = if is_unit { "Ok(()) => {}" } else { "Ok(v) => v," };
            format!(
                "match db.with_tx(|__tx| -> {ret_ty} {{\n{body}{pad}}}) {{\n{pad}    {ok_arm}\n{pad}    Err(e) => return {ERR_500},\n{pad}}}"
            )
        }
        SqlAdapter::Mysql | SqlAdapter::Postgres => {
            let ok_arm = if is_unit { "Ok(()) => {}" } else { "Ok(v) => v," };
            let mut out = String::new();
            let _ = writeln!(out, "match {{");
            let _ = writeln!(out, "{pad}    let mut __tx = match db.begin_tx().await {{");
            let _ = writeln!(out, "{pad}        Ok(t) => t,");
            let _ = writeln!(out, "{pad}        Err(e) => return {ERR_500},");
            let _ = writeln!(out, "{pad}    }};");
            let _ = writeln!(out, "{pad}    let __tx_res: {ret_ty} = async {{");
            out.push_str(body);
            let _ = writeln!(out, "{pad}    }}.await;");
            let _ = writeln!(out, "{pad}    match __tx_res {{");
            let _ = writeln!(out, "{pad}        Ok(__v) => match __tx.commit().await {{");
            let _ = writeln!(out, "{pad}            Ok(()) => Ok(__v),");
            let _ = writeln!(out, "{pad}            Err(e) => Err(format!(\"tx commit: {{e}}\")),");
            let _ = writeln!(out, "{pad}        }},");
            let _ = writeln!(out, "{pad}        Err(__e) => {{ let _ = __tx.rollback().await; Err(__e) }}");
            let _ = writeln!(out, "{pad}    }}");
            let _ = writeln!(out, "{pad}}} {{");
            let _ = writeln!(out, "{pad}    {ok_arm}");
            let _ = writeln!(out, "{pad}    Err(e) => return {ERR_500},");
            let _ = write!(out, "{pad}}}");
            out
        }
    }
}

fn lower_tx_core(
    ctx: &mut SqlLowerCtx<'_>,
    call: &ruby_prism::CallNode<'_>,
    env: &BTreeMap<String, VarType>,
    indent: usize,
    expect_value: bool,
) -> Option<(String, VarType)> {
    if !is_tx_call(call) || ctx.in_tx {
        return None;
    }
    let adapter = ctx.ir.sql.database.as_ref()?.adapter;
    let block = call.block()?.as_block_node()?;
    let stmts: Vec<_> = block.body()?.as_statements_node()?.body().iter().collect();
    ctx.uses_db = true;
    ctx.in_tx = true;
    let mut tx_env = env.clone();
    let inner_indent = match adapter { SqlAdapter::Sqlite => indent + 4, SqlAdapter::Mysql | SqlAdapter::Postgres => indent + 8 };
    let res = lower_tx_block_stmts(ctx, &stmts, &mut tx_env, inner_indent, expect_value);
    ctx.in_tx = false;
    let (mut body, ty, ended_with_ok_or_diverge) = res?;
    let is_unit = !expect_value || ty == VarType::Unit;
    if !ended_with_ok_or_diverge {
        let _ = writeln!(body, "{}Ok(())", " ".repeat(inner_indent));
    }
    let callbacks = crate::emit::model_behavior::ir_has_model_behavior(ctx.ir);
    let code = wrap_tx_body(adapter, &body, is_unit, indent, callbacks);
    Some((code, if is_unit { VarType::Unit } else { ty }))
}

/// Lower value-producing `x = transaction do ... end` into an `Expr`.
pub(crate) fn try_lower_tx_expr(
    ctx: &mut SqlLowerCtx<'_>,
    call: &ruby_prism::CallNode<'_>,
    env: &BTreeMap<String, VarType>,
) -> Option<Expr> {
    if let Some(ex) = crate::emit::cp5c_body::try_lower_sql_call(ctx, call, env) {
        return Some(ex);
    }
    let (code, ty) = lower_tx_core(ctx, call, env, 4, true)?;
    Some(Expr { code, ty, is_str_lit: false })
}

/// Lower bare statement `transaction do ... end` inside a route handler body.
pub(crate) fn try_lower_tx_stmt(
    ctx: &mut SqlLowerCtx<'_>,
    call: &ruby_prism::CallNode<'_>,
    env: &BTreeMap<String, VarType>,
    indent: usize,
) -> Option<String> {
    let (code, _) = lower_tx_core(ctx, call, env, indent, false)?;
    let pad = " ".repeat(indent);
    Some(format!("{pad}{code}\n"))
}
