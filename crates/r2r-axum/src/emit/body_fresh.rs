//! Conditional GET (`fresh_when`, `stale?`, and `etag`) lowering for web and SQL handlers.

use crate::emit::body::split_call_args;
use crate::emit::body_sql_expr::{strip_outer_parens, Expr, SqlLowerCtx, VarType};
use crate::emit::body_sql_ext::with_route_meta;
use crate::emit::body_sql_web::{lower_cond_expr as lower_sql_cond, lower_string_expr as lower_sql_str};
use crate::emit::body_web::{finish_expr, lower_cond_expr as lower_web_cond, lower_string_expr as lower_web_str, lower_value_expr, WType, WebCtx};
use r2r_core::types::ScalarType;
use std::collections::BTreeMap;

/// Return `true` when `node` (unwrapping parens) is a bare `stale?(...)` call.
pub(crate) fn is_stale_call(node: &ruby_prism::Node<'_>) -> bool {
    if let Some(p) = node.as_parentheses_node() {
        return p.body().and_then(|b| b.as_statements_node()).and_then(|s| s.body().iter().next()).is_some_and(|n| is_stale_call(&n));
    }
    node.as_call_node().is_some_and(|c| c.receiver().is_none() && c.block().is_none() && c.name().as_slice() == b"stale?")
}

fn validate_fresh_args<'a>(
    pos: &'a [ruby_prism::Node<'a>],
    kw: &'a BTreeMap<String, ruby_prism::Node<'a>>,
) -> Option<(Option<(&'a ruby_prism::Node<'a>, bool)>, Option<&'a ruby_prism::Node<'a>>, Option<&'a ruby_prism::Node<'a>>, Option<&'a ruby_prism::Node<'a>>)> {
    for k in kw.keys() {
        if !matches!(k.as_str(), "etag" | "strong_etag" | "last_modified" | "public" | "cache_control") {
            return None;
        }
    }
    if kw.contains_key("etag") && kw.contains_key("strong_etag") {
        return None;
    }
    let etag_spec = if let Some(n) = kw.get("strong_etag") {
        if !pos.is_empty() { return None; }
        Some((n, true))
    } else if let Some(n) = kw.get("etag") {
        if !pos.is_empty() { return None; }
        Some((n, false))
    } else if pos.len() == 1 {
        Some((&pos[0], false))
    } else if pos.is_empty() {
        None
    } else {
        return None;
    };
    let lm_node = kw.get("last_modified");
    if etag_spec.is_none() && lm_node.is_none() {
        return None;
    }
    Some((etag_spec, lm_node, kw.get("public"), kw.get("cache_control")))
}

fn build_freshness_block(
    etag_binding: Option<(&str, String, bool)>,
    lm_expr: String,
    pub_expr: String,
    cc_binding: Option<String>,
) -> String {
    let mut pre = String::new();
    let etag_arg = match etag_binding {
        Some(("opt", code, strong)) => {
            pre.push_str(&format!("let __fw_etag = {code}; "));
            format!("__fw_etag.as_deref().map(|__s| (__s, {strong}))")
        }
        Some((_, code, strong)) => {
            pre.push_str(&format!("let __fw_etag = {code}; "));
            format!("Some((__fw_etag.as_str(), {strong}))")
        }
        None => "None".to_string(),
    };
    let cc_arg = match cc_binding {
        Some(code) => {
            pre.push_str(&format!("let __fw_cc = {code}; "));
            "Some(__fw_cc.as_str())".to_string()
        }
        None => "None".to_string(),
    };
    format!(
        "{{ {pre}crate::web_runtime::r2r_freshness_check(&method, &headers, &mut __web_bag, {etag_arg}, {lm_expr}, {pub_expr}, {cc_arg}) }}"
    )
}

fn build_web_freshness(
    ctx: &mut WebCtx<'_>,
    pos: &[ruby_prism::Node<'_>],
    kw: &BTreeMap<String, ruby_prism::Node<'_>>,
) -> Option<String> {
    let (etag_spec, lm_node, pub_node, cc_node) = validate_fresh_args(pos, kw)?;
    let etag_binding = match etag_spec {
        Some((n, strong)) => {
            let (expr, ty) = lower_value_expr(ctx, n)?;
            match ty {
                WType::OptStr => Some(("opt", expr, strong)),
                _ => Some(("str", lower_web_str(ctx, n)?, strong)),
            }
        }
        None => None,
    };
    let lm_expr = match lm_node {
        Some(n) => {
            let (expr, ty) = lower_value_expr(ctx, n)?;
            match ty {
                WType::Int => format!("Some({expr})"),
                WType::OptInt => expr,
                WType::Str => format!("crate::web_runtime::r2r_parse_http_date(&({expr}))"),
                WType::OptStr => format!("({expr}).as_deref().and_then(crate::web_runtime::r2r_parse_http_date)"),
                _ => return None,
            }
        }
        None => "None".to_string(),
    };
    let pub_expr = match pub_node {
        Some(n) => lower_web_cond(ctx, n)?,
        None => "false".to_string(),
    };
    let cc_binding = match cc_node {
        Some(n) => Some(lower_web_str(ctx, n)?),
        None => None,
    };
    ctx.f.headers = true;
    ctx.f.bag = true;
    ctx.f.method = true;
    Some(build_freshness_block(etag_binding, lm_expr, pub_expr, cc_binding))
}

fn build_sql_freshness(
    ctx: &mut SqlLowerCtx<'_>,
    pos: &[ruby_prism::Node<'_>],
    kw: &BTreeMap<String, ruby_prism::Node<'_>>,
    env: &BTreeMap<String, VarType>,
) -> Option<String> {
    let (etag_spec, lm_node, pub_node, cc_node) = validate_fresh_args(pos, kw)?;
    let etag_binding = match etag_spec {
        Some((n, strong)) => {
            let e = crate::emit::body_sql_expr::lower_expr(ctx, n, env)?;
            match e.ty {
                VarType::OptScalar(ScalarType::String) => Some(("opt", format!("({}).clone()", e.code), strong)),
                VarType::Nil => None,
                _ => Some(("str", lower_sql_str(ctx, n, env)?, strong)),
            }
        }
        None => None,
    };
    let lm_expr = match lm_node {
        Some(n) => {
            let e = crate::emit::body_sql_expr::lower_expr(ctx, n, env)?;
            match e.ty {
                VarType::Scalar(ScalarType::I64) => format!("Some({})", e.code),
                VarType::Scalar(ScalarType::I32) => format!("Some(i64::from({}))", e.code),
                VarType::U64 => format!("Some(({}) as i64)", e.code),
                VarType::OptScalar(ScalarType::I64) => e.code,
                VarType::OptScalar(ScalarType::I32) => format!("({}).map(i64::from)", e.code),
                VarType::Scalar(ScalarType::String) => format!("crate::web_runtime::r2r_parse_http_date(&({}))", e.code),
                VarType::OptScalar(ScalarType::String) => format!("({}).as_deref().and_then(crate::web_runtime::r2r_parse_http_date)", e.code),
                VarType::Nil => "None".to_string(),
                _ => return None,
            }
        }
        None => "None".to_string(),
    };
    let pub_expr = match pub_node {
        Some(n) => strip_outer_parens(&lower_sql_cond(ctx, n, env)?.code).to_string(),
        None => "false".to_string(),
    };
    let cc_binding = match cc_node {
        Some(n) => Some(lower_sql_str(ctx, n, env)?),
        None => None,
    };
    ctx.uses_headers = true;
    ctx.uses_bag = true;
    Some(build_freshness_block(etag_binding, lm_expr, pub_expr, cc_binding))
}

/// Lower `fresh_when(...)` in `body_web`.
pub(crate) fn lower_fresh_when_web(
    ctx: &mut WebCtx<'_>,
    pos: &[ruby_prism::Node<'_>],
    kw: &BTreeMap<String, ruby_prism::Node<'_>>,
    indent: usize,
) -> Option<String> {
    let check = build_web_freshness(ctx, pos, kw)?;
    let ret = finish_expr(ctx, "crate::web_runtime::r2r_not_modified_response()");
    let pad = " ".repeat(indent);
    Some(format!("{pad}if {check} {{ return {ret}; }}"))
}

/// Lower `stale?(...)` as a `WType::Bool` expression in `body_web`.
pub(crate) fn lower_stale_web(
    ctx: &mut WebCtx<'_>,
    pos: &[ruby_prism::Node<'_>],
    kw: &BTreeMap<String, ruby_prism::Node<'_>>,
) -> Option<(String, WType)> {
    let check = build_web_freshness(ctx, pos, kw)?;
    Some((format!("!({check})"), WType::Bool))
}

/// Lower `fresh_when(...)` statement in SQL/unified route bodies.
pub(crate) fn lower_fresh_when_sql(
    ctx: &mut SqlLowerCtx<'_>,
    stmt: &ruby_prism::Node<'_>,
    env: &BTreeMap<String, VarType>,
    indent: usize,
) -> Option<String> {
    let call = stmt.as_call_node()?;
    if call.receiver().is_some() || call.block().is_some() || call.name().as_slice() != b"fresh_when" {
        return None;
    }
    let (pos, kw) = split_call_args(&call)?;
    let check = build_sql_freshness(ctx, &pos, &kw, env)?;
    let ret_expr = if with_route_meta(|m| m.in_rescue_unique) {
        "Ok(crate::web_runtime::r2r_not_modified_response())"
    } else if ctx.in_role_value_block {
        "Err(crate::web_runtime::r2r_not_modified_response())"
    } else {
        "crate::web_runtime::r2r_not_modified_response()"
    };
    let pad = " ".repeat(indent);
    Some(format!("{pad}if {check} {{ return {ret_expr}; }}\n"))
}

/// Lower `stale?(...)` (and parens/negation/boolean combinations containing it) in SQL conditions.
pub(crate) fn lower_stale_sql_cond(
    ctx: &mut SqlLowerCtx<'_>,
    node: &ruby_prism::Node<'_>,
    env: &BTreeMap<String, VarType>,
) -> Option<Expr> {
    if let Some(p) = node.as_parentheses_node() {
        let inner = p.body()?.as_statements_node()?.body().iter().next()?;
        let e = lower_stale_sql_cond(ctx, &inner, env)?;
        return Some(Expr { code: format!("({})", e.code), ty: e.ty, is_str_lit: false });
    }
    if let Some(and_n) = node.as_and_node() {
        if has_stale_subtree(&and_n.left()) || has_stale_subtree(&and_n.right()) {
            let l = lower_sql_cond(ctx, &and_n.left(), env)?;
            let r = lower_sql_cond(ctx, &and_n.right(), env)?;
            return Some(Expr { code: format!("({}) && ({})", l.code, r.code), ty: VarType::Scalar(ScalarType::Bool), is_str_lit: false });
        }
        return None;
    }
    if let Some(or_n) = node.as_or_node() {
        if has_stale_subtree(&or_n.left()) || has_stale_subtree(&or_n.right()) {
            let l = lower_sql_cond(ctx, &or_n.left(), env)?;
            let r = lower_sql_cond(ctx, &or_n.right(), env)?;
            return Some(Expr { code: format!("({}) || ({})", l.code, r.code), ty: VarType::Scalar(ScalarType::Bool), is_str_lit: false });
        }
        return None;
    }
    let call = node.as_call_node()?;
    if call.name().as_slice() == b"!" && call.arguments().is_none() && call.block().is_none() {
        let recv = call.receiver()?;
        let inner = lower_stale_sql_cond(ctx, &recv, env)?;
        return Some(Expr { code: format!("!({})", inner.code), ty: VarType::Scalar(ScalarType::Bool), is_str_lit: false });
    }
    if call.receiver().is_some() || call.block().is_some() || call.name().as_slice() != b"stale?" {
        return None;
    }
    let (pos, kw) = split_call_args(&call)?;
    let check = build_sql_freshness(ctx, &pos, &kw, env)?;
    Some(Expr { code: format!("!({check})"), ty: VarType::Scalar(ScalarType::Bool), is_str_lit: false })
}

fn has_stale_subtree(node: &ruby_prism::Node<'_>) -> bool {
    if is_stale_call(node) { return true; }
    if let Some(p) = node.as_parentheses_node() {
        return p.body().and_then(|b| b.as_statements_node()).and_then(|s| s.body().iter().next()).is_some_and(|n| has_stale_subtree(&n));
    }
    if let Some(a) = node.as_and_node() { return has_stale_subtree(&a.left()) || has_stale_subtree(&a.right()); }
    if let Some(o) = node.as_or_node() { return has_stale_subtree(&o.left()) || has_stale_subtree(&o.right()); }
    if let Some(c) = node.as_call_node() {
        if c.name().as_slice() == b"!" { return c.receiver().is_some_and(|r| has_stale_subtree(&r)); }
    }
    false
}

/// Lower `etag(expr)` using `"etag".to_string()` so it matches `WebResponseBag::set_header(String, String)`.
pub(crate) fn lower_etag_stmt(ctx: &mut SqlLowerCtx<'_>, stmt: &ruby_prism::Node<'_>, env: &BTreeMap<String, VarType>, indent: usize) -> Option<String> {
    let call = stmt.as_call_node()?;
    if call.receiver().is_some() || call.block().is_some() || call.name().as_slice() != b"etag" { return None; }
    let (pos, kw) = split_call_args(&call)?;
    if pos.len() != 1 || !kw.is_empty() { return None; }
    let val = lower_sql_str(ctx, &pos[0], env)?;
    ctx.uses_headers = true;
    ctx.uses_bag = true;
    let pad = " ".repeat(indent);
    Some(format!("{pad}{{ let __etag_raw = {val}; if !__etag_raw.is_empty() {{ let __etag_norm = crate::cp5c_rt::normalize_etag(&__etag_raw); if headers.get(axum::http::header::IF_NONE_MATCH).and_then(|v| v.to_str().ok()).is_some_and(|inm| inm.split(',').any(|c| crate::cp5c_rt::normalize_etag(c.trim()) == __etag_norm)) {{ return (axum::http::StatusCode::NOT_MODIFIED, [(axum::http::header::ETAG, __etag_norm)]).into_response(); }} __web_bag.set_header(\"etag\".to_string(), __etag_norm); }} }}\n"))
}
