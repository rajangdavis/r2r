//! Lowering pass from `r2r-axum` `AxumIr` to Tier-0 `r2r-ir` `IrModule`.
//!
//! Emits deterministic, effect-annotated route handler functions (`route_0`,
//! `route_1`, ...), optional `not_found_handler`, and Wave T4 authentication /
//! authorization guard preludes using `r2r-ir` HTTP and HTML capabilities.

use std::collections::BTreeMap;
use std::path::Path;

use r2r_core::diagnostic::{CompileError, Diagnostic, Span};
use r2r_ir::{
    validate_module, BinOp, CapabilityDecl, CapabilityId, EffectMask, IrExpr, IrFn, IrLit,
    IrModule, IrPattern, IrStmt, IrType, MatchArm, UnaryOp, CAP_HTML_CONCAT, CAP_HTML_RENDER,
    CAP_HTTP_AUTH_AUTHENTICATED, CAP_HTTP_AUTH_HAS_ROLE, CAP_HTTP_AUTH_HAS_SCOPE_BIT,
    CAP_HTTP_AUTH_IN_PACK, CAP_HTTP_BODY, CAP_HTTP_FILE_TEXT, CAP_HTTP_HEADER, CAP_HTTP_METHOD,
    CAP_HTTP_PARAM, CAP_HTTP_PATH, CAP_HTTP_QUERY, CAP_HTTP_REDIRECT, CAP_HTTP_RESPOND,
};

use crate::ir::{AxumIr, RouteSpec};
use crate::lower_ir_expr::{
    cap_call, lower_cond_expr, lower_resp_expr, lower_val_expr, node_to_ir_lit, not_found_expr,
    respond_expr, stmts_vec, str_lit, BodyLowerCtx, CT_TEXT,
};

/// Lowered metadata for a single HTTP route handler in [`AxumLoweredIr`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoweredRouteMeta {
    pub method: String,
    pub path: String,
    pub fn_name: String,
    pub has_auth_guard: bool,
    pub renders_view: Option<String>,
}

/// Complete lowered Tier-0 `r2r-ir` bundle for an `r2r-axum` application.
#[derive(Debug, Clone)]
pub struct AxumLoweredIr {
    pub module: IrModule,
    pub routes: Vec<LoweredRouteMeta>,
    pub not_found_fn: Option<String>,
    pub html_ir: r2r_html::HtmlIr,
}

/// Parse, compile, and lower an `r2r-axum` DSL source file into [`AxumLoweredIr`].
pub fn lower_to_ir(path: &Path, source: &str) -> Result<AxumLoweredIr, CompileError> {
    let path_str = path.to_string_lossy();
    let ir = crate::compile(path_str.as_ref(), source)?;
    lower_axum_ir(&ir)
}

/// Lower a compiled [`AxumIr`] into a validated [`AxumLoweredIr`].
pub fn lower_axum_ir(ir: &AxumIr) -> Result<AxumLoweredIr, CompileError> {
    let mut module = IrModule::new(sanitize_module_name(&ir.name), "web");
    module.capabilities = web_capabilities();

    let route_effects = EffectMask::NET.union(EffectMask::IO);
    let has_not_found = ir.not_found.is_some();

    let mut routes = Vec::with_capacity(ir.routes.len());
    for (idx, route) in ir.routes.iter().enumerate() {
        let fn_name = format!("route_{idx}");
        let mut body = build_auth_guard_prelude(ir, route)?;
        let (body_stmts, inferred_view) = lower_route_body(ir, route, has_not_found);
        body.extend(body_stmts);

        let has_auth_guard = route.auth_guard.is_protected() || route.auth_guard.pack.is_some();
        let renders_view = route.renders_view.clone().or(inferred_view);

        module.functions.push(IrFn {
            name: fn_name.clone(),
            public: true,
            params: Vec::new(),
            ret: IrType::Str,
            effects: route_effects,
            body,
            doc: route.description.clone(),
            mut_self_state: None,
        });

        routes.push(LoweredRouteMeta {
            method: route.method.as_upper().to_string(),
            path: route.path.clone(),
            fn_name,
            has_auth_guard,
            renders_view,
        });
    }

    let not_found_fn = if let Some(ref nf) = ir.not_found {
        let (body, _) = lower_route_body(ir, nf, false);
        module.functions.push(IrFn {
            name: "not_found_handler".to_string(),
            public: true,
            params: Vec::new(),
            ret: IrType::Str,
            effects: route_effects,
            body,
            doc: Some("404 fallback handler".to_string()),
            mut_self_state: None,
        });
        Some("not_found_handler".to_string())
    } else {
        None
    };

    if let Err(errors) = validate_module(&module) {
        let joined = errors.iter().map(ToString::to_string).collect::<Vec<_>>().join("; ");
        return Err(CompileError::from_diagnostic(Diagnostic::at(
            &ir.source,
            Span { line: 1, col: 1, end_line: 1, end_col: 1 },
            "E-AXUM-IR",
            format!("lowered r2r-ir module failed validation: {joined}"),
        )));
    }

    Ok(AxumLoweredIr { module, routes, not_found_fn, html_ir: ir.html.clone() })
}

/// Match an incoming HTTP `method` and `path` against lowered routes.
///
/// Supports static segments, `:param` / `{param}` captures, and `*wildcard`
/// trailing captures. Query strings and fragments on `path` are ignored during
/// path matching. Prefers more specific routes (non-wildcard, more static
/// segments), breaking ties by declaration order.
pub fn match_route(
    routes: &[LoweredRouteMeta],
    method: &str,
    path: &str,
) -> Option<(usize, BTreeMap<String, String>)> {
    let clean_path = path.split(['?', '#']).next().unwrap_or(path);
    let req_segs: Vec<&str> = clean_path.split('/').filter(|s| !s.is_empty()).collect();

    let mut best: Option<((bool, usize, usize), usize, BTreeMap<String, String>)> = None;
    for (idx, route) in routes.iter().enumerate() {
        if !route.method.eq_ignore_ascii_case(method) { continue; }
        let pat_clean = route.path.split(['?', '#']).next().unwrap_or(&route.path);
        let pat_segs: Vec<&str> = pat_clean.split('/').filter(|s| !s.is_empty()).collect();
        if let Some((rank, params)) = match_segments(&pat_segs, &req_segs) {
            if best.as_ref().is_none_or(|(best_rank, _, _)| rank > *best_rank) {
                best = Some((rank, idx, params));
            }
        }
    }
    best.map(|(_, idx, params)| (idx, params))
}

fn match_segments(pat_segs: &[&str], req_segs: &[&str]) -> Option<((bool, usize, usize), BTreeMap<String, String>)> {
    let mut params = BTreeMap::new();
    let (mut static_count, mut param_count) = (0usize, 0usize);

    for (i, &pat) in pat_segs.iter().enumerate() {
        if let Some(wild_name) = pat.strip_prefix('*') {
            let key = if wild_name.is_empty() { "wildcard" } else { wild_name };
            let rest = if i < req_segs.len() { req_segs[i..].join("/") } else { String::new() };
            params.insert(key.to_string(), rest);
            return Some(((false, static_count, param_count), params));
        }
        let &req = req_segs.get(i)?;
        if let Some(pname) = pat.strip_prefix(':')
            .or_else(|| pat.strip_prefix('{').and_then(|s| s.strip_suffix('}')))
            .filter(|s| !s.is_empty())
        {
            params.insert(pname.to_string(), req.to_string());
            param_count += 1;
        } else if pat == req {
            static_count += 1;
        } else {
            return None;
        }
    }
    (pat_segs.len() == req_segs.len()).then_some(((true, static_count, param_count), params))
}

fn build_auth_guard_prelude(ir: &AxumIr, route: &RouteSpec) -> Result<Vec<IrStmt>, CompileError> {
    let guard = &route.auth_guard;
    let needs_auth = guard.require_auth
        || !guard.required_scopes.is_empty()
        || !guard.required_roles.is_empty()
        || guard.pack.is_some();
    if !needs_auth { return Ok(Vec::new()); }

    let mut stmts = vec![guard_reject_if_false(
        cap_call(CAP_HTTP_AUTH_AUTHENTICATED, Vec::new()),
        401,
        r#"{"error":"unauthorized"}"#,
    )];
    for role in &guard.required_roles {
        stmts.push(guard_reject_if_false(
            cap_call(CAP_HTTP_AUTH_HAS_ROLE, vec![str_lit(role.clone())]),
            403,
            r#"{"error":"forbidden"}"#,
        ));
    }
    for scope in &guard.required_scopes {
        let bit = ir.auth.as_ref().and_then(|a| a.scope_bit(scope)).ok_or_else(|| {
            CompileError::from_diagnostic(Diagnostic::at(
                &ir.source,
                Span { line: route.line, col: 1, end_line: route.line, end_col: 1 },
                "E-AUTH-SCOPE",
                format!("route `{} {}` requires undeclared auth scope `{scope}`", route.method.as_upper(), route.path),
            ))
        })?;
        stmts.push(guard_reject_if_false(
            cap_call(CAP_HTTP_AUTH_HAS_SCOPE_BIT, vec![IrExpr::Lit(IrLit::U64(u64::from(bit)))]),
            403,
            r#"{"error":"forbidden"}"#,
        ));
    }
    if let Some(ref pack) = guard.pack {
        stmts.push(guard_reject_if_false(
            cap_call(CAP_HTTP_AUTH_IN_PACK, vec![str_lit(pack.clone())]),
            403,
            r#"{"error":"forbidden"}"#,
        ));
    }
    Ok(stmts)
}

fn guard_reject_if_false(check: IrExpr, status: u64, body: &str) -> IrStmt {
    IrStmt::If {
        cond: IrExpr::Unary { op: UnaryOp::Not, expr: Box::new(check) },
        then_body: vec![IrStmt::Return(Some(respond_expr(status, str_lit("application/json"), str_lit(body))))],
        else_body: Vec::new(),
    }
}

fn lower_route_body(ir: &AxumIr, route: &RouteSpec, has_not_found: bool) -> (Vec<IrStmt>, Option<String>) {
    let mut ctx = BodyLowerCtx::new(ir, has_not_found);
    let trimmed = route.body_source.trim();
    if trimmed.is_empty() {
        return (vec![IrStmt::Return(Some(respond_expr(200, str_lit(CT_TEXT), str_lit(""))))], None);
    }

    let wrapped = format!("__r2r_route {}", route.body_source);
    let wp = ruby_prism::parse(wrapped.as_bytes());
    if wp.errors().next().is_none() {
        if let Some(nodes) = extract_wrapped_block_stmts(&wp) {
            let stmts = lower_stmt_list(&mut ctx, &nodes, true);
            return (stmts, ctx.inferred_view);
        }
    }

    let dp = ruby_prism::parse(trimmed.as_bytes());
    if dp.errors().next().is_none() {
        if let Some(prog) = dp.node().as_program_node() {
            let nodes: Vec<_> = prog.statements().body().iter().collect();
            let stmts = lower_stmt_list(&mut ctx, &nodes, true);
            return (stmts, ctx.inferred_view);
        }
    }

    let fallback = format!("{} {}", route.method.as_upper(), route.path);
    (vec![IrStmt::Return(Some(respond_expr(200, str_lit(CT_TEXT), str_lit(fallback))))], None)
}

fn extract_wrapped_block_stmts<'a>(parsed: &'a ruby_prism::ParseResult<'a>) -> Option<Vec<ruby_prism::Node<'a>>> {
    let call = parsed.node().as_program_node()?.statements().body().iter().next()?.as_call_node()?;
    let block = call.block()?.as_block_node()?;
    let Some(body) = block.body() else { return Some(Vec::new()); };
    Some(body.as_statements_node()?.body().iter().collect())
}

fn lower_stmt_list(ctx: &mut BodyLowerCtx<'_>, nodes: &[ruby_prism::Node<'_>], tail_resp: bool) -> Vec<IrStmt> {
    if nodes.is_empty() {
        return if tail_resp {
            vec![IrStmt::Return(Some(respond_expr(200, str_lit(CT_TEXT), str_lit(""))))]
        } else {
            Vec::new()
        };
    }
    let last_idx = nodes.len() - 1;
    let mut out = Vec::new();
    for (i, node) in nodes.iter().enumerate() {
        out.extend(lower_stmt(ctx, node, tail_resp && i == last_idx));
    }
    out
}

fn lower_stmt(ctx: &mut BodyLowerCtx<'_>, node: &ruby_prism::Node<'_>, is_tail: bool) -> Vec<IrStmt> {
    if let Some(lvar) = node.as_local_variable_write_node() {
        if let Ok(name) = std::str::from_utf8(lvar.name().as_slice()) {
            let name = name.to_string();
            let val = lower_val_expr(ctx, &lvar.value());
            if let IrExpr::Lit(IrLit::Str(ref s)) = val {
                ctx.const_str.insert(name.clone(), s.clone());
            } else {
                ctx.const_str.remove(&name);
            }
            let bind = if ctx.vars.insert(name.clone()) {
                IrStmt::Let { name: name.clone(), mutable: true, ty: None, value: val }
            } else {
                IrStmt::Assign { target: name.clone(), value: val }
            };
            return if is_tail {
                vec![bind, IrStmt::Return(Some(respond_expr(200, str_lit(CT_TEXT), IrExpr::Var(name))))]
            } else {
                vec![bind]
            };
        }
    }
    if let Some(ret) = node.as_return_node() {
        let expr = ret.arguments().and_then(|a| a.arguments().iter().next())
            .map(|arg| lower_resp_expr(ctx, &arg))
            .unwrap_or_else(|| respond_expr(200, str_lit(CT_TEXT), str_lit("")));
        return vec![IrStmt::Return(Some(expr))];
    }
    if let Some(case_n) = node.as_case_node() { return vec![lower_case_stmt(ctx, &case_n, is_tail)]; }
    if let Some(if_n) = node.as_if_node() { return vec![lower_if_stmt(ctx, &if_n, is_tail)]; }
    if let Some(un_n) = node.as_unless_node() {
        let cond = IrExpr::Unary { op: UnaryOp::Not, expr: Box::new(lower_cond_expr(ctx, &un_n.predicate())) };
        let sub = un_n.else_clause().map(|e| e.as_node());
        return vec![lower_branch_stmt(ctx, cond, &stmts_vec(un_n.statements()), sub, is_tail)];
    }
    if is_tail { vec![IrStmt::Return(Some(lower_resp_expr(ctx, node)))] }
    else { vec![IrStmt::Expr(lower_val_expr(ctx, node))] }
}

fn lower_if_stmt(ctx: &mut BodyLowerCtx<'_>, if_n: &ruby_prism::IfNode<'_>, is_tail: bool) -> IrStmt {
    let cond = lower_cond_expr(ctx, &if_n.predicate());
    lower_branch_stmt(ctx, cond, &stmts_vec(if_n.statements()), if_n.subsequent(), is_tail)
}

fn lower_branch_stmt(
    ctx: &mut BodyLowerCtx<'_>,
    cond: IrExpr,
    then_nodes: &[ruby_prism::Node<'_>],
    subsequent: Option<ruby_prism::Node<'_>>,
    is_tail: bool,
) -> IrStmt {
    let (saved_const, saved_vars) = (ctx.const_str.clone(), ctx.vars.clone());
    let then_body = lower_stmt_list(ctx, then_nodes, is_tail);
    ctx.const_str = saved_const.clone();
    ctx.vars = saved_vars.clone();
    let else_body = match subsequent {
        Some(sub) => {
            if let Some(elsif_n) = sub.as_if_node() { vec![lower_if_stmt(ctx, &elsif_n, is_tail)] }
            else if let Some(else_n) = sub.as_else_node() { lower_stmt_list(ctx, &stmts_vec(else_n.statements()), is_tail) }
            else { Vec::new() }
        }
        None if is_tail => vec![IrStmt::Return(Some(respond_expr(200, str_lit(CT_TEXT), str_lit(""))))],
        None => Vec::new(),
    };
    ctx.const_str = saved_const;
    ctx.vars = saved_vars;
    IrStmt::If { cond, then_body, else_body }
}

fn lower_case_stmt(ctx: &mut BodyLowerCtx<'_>, case_n: &ruby_prism::CaseNode<'_>, is_tail: bool) -> IrStmt {
    let (saved_const, saved_vars) = (ctx.const_str.clone(), ctx.vars.clone());
    let Some(pred_node) = case_n.predicate() else {
        return lower_case_if_chain(ctx, case_n, None, is_tail);
    };

    let mut all_lit = true;
    let mut arms = Vec::new();
    for cond_node in case_n.conditions().iter() {
        let Some(wn) = cond_node.as_when_node() else { all_lit = false; break; };
        let lits: Option<Vec<IrLit>> = wn.conditions().iter().map(|c| node_to_ir_lit(&c)).collect();
        let Some(lits) = lits.filter(|v| !v.is_empty()) else { all_lit = false; break; };
        ctx.const_str = saved_const.clone();
        ctx.vars = saved_vars.clone();
        let body = lower_stmt_list(ctx, &stmts_vec(wn.statements()), is_tail);
        for lit in lits { arms.push(MatchArm { pattern: IrPattern::Lit(lit), body: body.clone() }); }
    }
    if !all_lit {
        ctx.const_str = saved_const;
        ctx.vars = saved_vars;
        let pred = lower_val_expr(ctx, &pred_node);
        return lower_case_if_chain(ctx, case_n, Some(pred), is_tail);
    }

    ctx.const_str = saved_const.clone();
    ctx.vars = saved_vars.clone();
    let else_body = lower_case_else(ctx, case_n.else_clause(), is_tail);
    arms.push(MatchArm { pattern: IrPattern::Wildcard, body: else_body });
    ctx.const_str = saved_const;
    ctx.vars = saved_vars;
    IrStmt::Match { scrutinee: lower_val_expr(ctx, &pred_node), arms }
}

fn lower_case_else(ctx: &mut BodyLowerCtx<'_>, ec: Option<ruby_prism::ElseNode<'_>>, is_tail: bool) -> Vec<IrStmt> {
    if let Some(else_n) = ec { lower_stmt_list(ctx, &stmts_vec(else_n.statements()), is_tail) }
    else if is_tail { vec![IrStmt::Return(Some(not_found_expr(ctx)))] }
    else { Vec::new() }
}

fn lower_case_if_chain(
    ctx: &mut BodyLowerCtx<'_>,
    case_n: &ruby_prism::CaseNode<'_>,
    scrutinee: Option<IrExpr>,
    is_tail: bool,
) -> IrStmt {
    let (saved_const, saved_vars) = (ctx.const_str.clone(), ctx.vars.clone());
    let mut else_body = lower_case_else(ctx, case_n.else_clause(), is_tail);
    let whens: Vec<_> = case_n.conditions().iter().collect();
    for cond_node in whens.into_iter().rev() {
        let Some(wn) = cond_node.as_when_node() else { continue; };
        ctx.const_str = saved_const.clone();
        ctx.vars = saved_vars.clone();
        let cond = wn.conditions().iter().map(|c| match &scrutinee {
            Some(s) => IrExpr::Binary { op: BinOp::Eq, lhs: Box::new(s.clone()), rhs: Box::new(lower_val_expr(ctx, &c)) },
            None => lower_cond_expr(ctx, &c),
        }).reduce(|a, b| IrExpr::Binary { op: BinOp::Or, lhs: Box::new(a), rhs: Box::new(b) })
            .unwrap_or(IrExpr::Lit(IrLit::Bool(false)));
        let then_body = lower_stmt_list(ctx, &stmts_vec(wn.statements()), is_tail);
        else_body = vec![IrStmt::If { cond, then_body, else_body }];
    }
    ctx.const_str = saved_const;
    ctx.vars = saved_vars;
    else_body.into_iter().next().unwrap_or_else(|| IrStmt::Return(Some(not_found_expr(ctx))))
}

fn web_capabilities() -> Vec<CapabilityDecl> {
    let (net, io) = (EffectMask::NET, EffectMask::IO);
    let decl = |id: &str, provider: &str, op: &str, takes: Vec<IrType>, gives: IrType, effects| CapabilityDecl {
        id: CapabilityId::new(id), provider: provider.to_string(), op: op.to_string(),
        takes, gives, effects, doc: None,
    };
    vec![
        decl(CAP_HTTP_PARAM, "http", "param", vec![IrType::Str], IrType::Str, net),
        decl(CAP_HTTP_QUERY, "http", "query", vec![IrType::Str], IrType::Str, net),
        decl(CAP_HTTP_HEADER, "http", "header", vec![IrType::Str], IrType::Str, net),
        decl(CAP_HTTP_METHOD, "http", "method", vec![], IrType::Str, net),
        decl(CAP_HTTP_PATH, "http", "path", vec![], IrType::Str, net),
        decl(CAP_HTTP_BODY, "http", "body", vec![], IrType::Str, net),
        decl(CAP_HTTP_AUTH_AUTHENTICATED, "http", "auth_authenticated", vec![], IrType::Bool, net),
        decl(CAP_HTTP_AUTH_HAS_ROLE, "http", "auth_has_role", vec![IrType::Str], IrType::Bool, net),
        decl(CAP_HTTP_AUTH_HAS_SCOPE_BIT, "http", "auth_has_scope_bit", vec![IrType::U64], IrType::Bool, net),
        decl(CAP_HTTP_AUTH_IN_PACK, "http", "auth_in_pack", vec![IrType::Str], IrType::Bool, net),
        decl(CAP_HTTP_RESPOND, "http", "respond", vec![IrType::U64, IrType::Str, IrType::Str], IrType::Str, net),
        decl(CAP_HTTP_REDIRECT, "http", "redirect", vec![IrType::U64, IrType::Str], IrType::Str, net),
        decl(CAP_HTTP_FILE_TEXT, "http", "file_text", vec![IrType::Str], IrType::Str, io),
        decl(CAP_HTML_RENDER, "html", "render", vec![IrType::Str, IrType::Vec(Box::new(IrType::Str))], IrType::Str, net),
        decl(CAP_HTML_CONCAT, "html", "concat", vec![IrType::Str, IrType::Str], IrType::Str, EffectMask::EMPTY),
    ]
}

fn sanitize_module_name(raw: &str) -> String {
    let out: String = raw.chars().map(|ch| if ch.is_ascii_alphanumeric() || ch == '_' { ch.to_ascii_lowercase() } else { '_' }).collect();
    let trimmed = out.trim_matches('_');
    if trimmed.is_empty() { "axum_app".to_string() } else { trimmed.to_string() }
}
