use crate::emit::body::{parse_status_code, safe_local_ident, split_call_args};
use crate::emit::body_model::{
    emit_fused_find_with_ref, extract_render_one_of_var, match_serializer_call,
    try_lower_model_expr, try_lower_serializer_render,
};
use crate::emit::body_sql_expr::{
    extract_nil_check, lower_expr, lower_json_expr, strip_outer_parens, try_lower_db_call,
    SqlLowerCtx, VarType,
};
use crate::emit::body_stream::{
    is_fusible_html_render_for_var, lower_html_render, match_db_list_query, match_html_render_call,
};
use crate::emit::body_sql_ext::{assemble_sql_handler, resolve_route_not_found_resp, set_route_meta, with_route_meta, RouteLowerMeta};
use crate::emit::body_sql_stmts::{lower_rails_non_final_stmt, lower_rails_response_stmt};
use crate::emit::body_sql_web::{lower_cond_expr, lower_web_response, lower_web_stmt};
use crate::ir::{AxumIr, RouteSpec};
use crate::reader::model::parse_model_chain;
use r2r_sql::ModelQueryKind;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

pub(crate) enum DeferredQuery<'a> {
    ModelChain(ruby_prism::Node<'a>),
    DbListQuery(ruby_prism::CallNode<'a>),
}

pub(crate) use crate::emit::body_sql_ext::{has_read_in, has_write_in, needs_mut_after, node_reads_var};
pub(crate) fn nil_check(node: &ruby_prism::Node<'_>) -> Option<(String, bool)> {
    if let Some(lv) = node.as_local_variable_read_node() {
        return std::str::from_utf8(lv.name().as_slice()).ok().map(|n| (n.to_string(), true));
    }
    extract_nil_check(node)
}

fn is_ser_render_of_var(ir: &AxumIr, stmt: &ruby_prism::Node<'_>, var: &str, method: &str) -> bool {
    let node = if let Some(ret) = stmt.as_return_node() {
        let Some(a) = ret.arguments().and_then(|a| a.arguments().iter().next()) else { return false; };
        a
    } else {
        let Some(c) = stmt.as_call_node() else { return false; };
        c.as_node()
    };
    let Some(call) = node.as_call_node() else { return false; };
    if call.receiver().is_some() || call.block().is_some() || call.name().as_slice() != b"render" { return false; }
    let Some((pos, kw)) = split_call_args(&call) else { return false; };
    if !pos.is_empty() { return false; }
    let Some(jnode) = kw.get("json") else { return false; };
    let target = if method == "render_many" {
        if let Some(h) = jnode.as_hash_node() {
            let elems: Vec<_> = h.elements().iter().collect();
            if elems.len() == 1 { elems[0].as_assoc_node().map(|a| a.value()) } else { None }
        } else { None }
    } else { None };
    let check_node = target.as_ref().unwrap_or(jnode);
    let Some((_, mname, spos, _)) = match_serializer_call(ir, check_node) else { return false; };
    if mname != method || spos.len() != 1 { return false; }
    spos[0].as_local_variable_read_node().is_some_and(|lv| lv.name().as_slice() == var.as_bytes())
}

fn is_find_branch_of_var(ir: &AxumIr, stmt: &ruby_prism::Node<'_>, var: &str) -> bool {
    if let Some(if_n) = stmt.as_if_node() {
        let Some((v, neg)) = nil_check(&if_n.predicate()) else { return false; };
        if v != var { return false; }
        let Some(else_n) = if_n.subsequent().and_then(|s| s.as_else_node()) else { return false; };
        let t: Vec<_> = if_n.statements().map(|s| s.body().iter().collect()).unwrap_or_default();
        let e: Vec<_> = else_n.statements().map(|s| s.body().iter().collect()).unwrap_or_default();
        let (none_s, some_s) = if neg { (&e, &t) } else { (&t, &e) };
        return !has_read_in(none_s, var) && some_s.len() == 1 && extract_render_one_of_var(ir, &some_s[0], var).is_some();
    }
    if let Some(un_n) = stmt.as_unless_node() {
        let Some((v, false)) = nil_check(&un_n.predicate()) else { return false; };
        if v != var { return false; }
        let Some(else_n) = un_n.else_clause() else { return false; };
        let t: Vec<_> = un_n.statements().map(|s| s.body().iter().collect()).unwrap_or_default();
        let e: Vec<_> = else_n.statements().map(|s| s.body().iter().collect()).unwrap_or_default();
        return !has_read_in(&e, var) && t.len() == 1 && extract_render_one_of_var(ir, &t[0], var).is_some();
    }
    false
}

fn extract_find_guard_stmts<'a>(stmt: &ruby_prism::Node<'a>, var: &str) -> Option<Vec<ruby_prism::Node<'a>>> {
    let if_n = stmt.as_if_node()?;
    if if_n.subsequent().is_some() { return None; }
    let (v, false) = nil_check(&if_n.predicate())? else { return None; };
    if v != var { return None; }
    let t: Vec<_> = if_n.statements().map(|s| s.body().iter().collect()).unwrap_or_default();
    if t.len() == 1 && !has_read_in(&t, var) { Some(t) } else { None }
}

fn can_defer_query<'a>(
    ir: &AxumIr,
    name: &str,
    rhs: &ruby_prism::Node<'a>,
    rest: &[ruby_prism::Node<'a>],
) -> Option<DeferredQuery<'a>> {
    if rest.is_empty() || has_write_in(rest, name) { return None; }
    if crate::emit::body_sql_ext::collect_all_reads(rhs).iter().any(|v| has_write_in(rest, v)) { return None; }
    let last = rest.len() - 1;
    if let Ok(Some(chain)) = parse_model_chain(rhs, &ir.sql) {
        let ok = match &chain.kind {
            ModelQueryKind::Paginate { .. } => {
                !has_read_in(&rest[..last], name) && is_ser_render_of_var(ir, &rest[last], name, "render_page")
            }
            ModelQueryKind::Find { .. } => {
                (!has_read_in(&rest[..last], name)
                    && (is_ser_render_of_var(ir, &rest[last], name, "render_one")
                        || is_find_branch_of_var(ir, &rest[last], name)))
                    || (rest.len() >= 2
                        && !has_read_in(&rest[..last - 1], name)
                        && extract_find_guard_stmts(&rest[last - 1], name).is_some()
                        && extract_render_one_of_var(ir, &rest[last], name).is_some())
            }
            ModelQueryKind::List { .. } => {
                !has_read_in(&rest[..last], name)
                    && (is_ser_render_of_var(ir, &rest[last], name, "render_many")
                        || is_fusible_html_render_for_var(ir, &rest[last], name))
            }
            ModelQueryKind::Includes { .. } => {
                !has_read_in(&rest[..last], name) && is_ser_render_of_var(ir, &rest[last], name, "render_many")
            }
            _ => false,
        };
        if ok { return Some(DeferredQuery::ModelChain(rhs.as_call_node()?.as_node())); }
        return None;
    }
    if let Some(call) = match_db_list_query(rhs, ir) {
        if !has_read_in(&rest[..last], name) && is_fusible_html_render_for_var(ir, &rest[last], name) {
            return Some(DeferredQuery::DbListQuery(call));
        }
    }
    None
}

/// Attempt to lower a SQL / JSON / typed-params Ruby* route body into an Axum handler.
pub fn try_emit_handler(ir: &AxumIr, hname: &str, route: &RouteSpec) -> Option<String> {
    if route.body_source.trim().is_empty() {
        return None;
    }
    let wrapped = format!("__r2r_route {}", route.body_source);
    let result = ruby_prism::parse(wrapped.as_bytes());
    if result.errors().next().is_some() {
        return None;
    }
    let program = result.node().as_program_node()?;
    let call = program.statements().body().iter().next()?.as_call_node()?;
    let block = call.block()?.as_block_node()?;
    let stmts_node = block.body()?.as_statements_node()?;
    let stmts: Vec<ruby_prism::Node<'_>> = stmts_node.body().iter().collect();

    let pspec = route.params.as_deref().and_then(|p| ir.find_params(p));
    let mut ctx = SqlLowerCtx {
        ir, route: Some(route), pspec, path_params: route.path_params(), used_path_params: BTreeSet::new(),
        uses_db: false, uses_query_params: false, uses_form_params: false, uses_json_params: false,
        uses_headers: false, uses_session: false, session_dirty: false, uses_flash: false,
        uses_bag: false, in_tx: false, in_role_value_block: false, in_model_method: false,
    };

    let nf_resp = resolve_route_not_found_resp(&mut ctx, route);
    set_route_meta(RouteLowerMeta { not_found_resp: nf_resp, in_rescue_unique: false, in_route_handler: true });
    let mut env = BTreeMap::new();
    let mut deferred = BTreeMap::new();
    let chain = ir.cp5c.route_filters.get(&crate::ir_cp5c::Cp5cConfig::route_key(route.method, &route.path));
    let lowered = if let Some(ch) = chain {
        crate::emit::body_sql_ext::lower_sql_filter_chain(&mut ctx, ch, &mut env)
    } else {
        lower_block(&mut ctx, &stmts, &mut env, &mut deferred, 4, true)
    };
    let assembled = lowered.and_then(|body_code| assemble_sql_handler(hname, &mut ctx, &body_code));
    set_route_meta(RouteLowerMeta::default());
    assembled
}

pub(crate) fn lower_block<'a>(
    ctx: &mut SqlLowerCtx<'_>,
    stmts: &[ruby_prism::Node<'a>],
    env: &mut BTreeMap<String, VarType>,
    deferred: &mut BTreeMap<String, DeferredQuery<'a>>,
    indent: usize,
    expect_response: bool,
) -> Option<String> {
    if stmts.is_empty() { return None; }
    let mut out = String::new();
    let last_idx = stmts.len() - 1;
    let mut idx = 0usize;
    while idx < stmts.len() {
        if expect_response && idx + 2 == stmts.len() {
            if let Some(if_n) = stmts[idx].as_if_node() {
                if let Some((vname, false)) = nil_check(&if_n.predicate()) {
                    if let (Some(guard_stmts), Some(DeferredQuery::ModelChain(rhs)), Some((ser, st))) = (
                        extract_find_guard_stmts(&stmts[idx], &vname),
                        deferred.get(&vname),
                        extract_render_one_of_var(ctx.ir, &stmts[idx + 1], &vname),
                    ) {
                        if let Ok(Some(chain)) = parse_model_chain(rhs, &ctx.ir.sql) {
                            let mut none_env = env.clone();
                            let none_code = lower_response_stmt(ctx, &guard_stmts[0], &mut none_env, deferred, indent + 8)?;
                            let fused = emit_fused_find_with_ref(ctx, ser, &chain, st, &none_code, env, indent)?;
                            out.push_str(&fused);
                            if !fused.ends_with('\n') { out.push('\n'); }
                            break;
                        }
                    }
                }
            }
        }
        let code = if idx == last_idx && expect_response {
            lower_response_stmt(ctx, &stmts[idx], env, deferred, indent)?
        } else {
            lower_non_final_stmt(ctx, &stmts[idx], &stmts[idx + 1..], env, deferred, indent)?
        };
        if !code.is_empty() {
            out.push_str(&code);
            if !code.ends_with('\n') { out.push('\n'); }
        }
        idx += 1;
    }
    Some(out)
}

pub(crate) fn lower_non_final_stmt<'a>(
    ctx: &mut SqlLowerCtx<'_>,
    stmt: &ruby_prism::Node<'a>,
    rest: &[ruby_prism::Node<'a>],
    env: &mut BTreeMap<String, VarType>,
    deferred: &mut BTreeMap<String, DeferredQuery<'a>>,
    indent: usize,
) -> Option<String> {
    let pad = " ".repeat(indent);
    if let Some(lvar) = stmt.as_local_variable_write_node() {
        let name = std::str::from_utf8(lvar.name().as_slice()).ok()?.to_string();
        if !env.contains_key(&name) {
            if let Some(dq) = can_defer_query(ctx.ir, &name, &lvar.value(), rest) {
                deferred.insert(name, dq);
                return Some(String::new());
            }
        }
        let expr = lower_expr(ctx, &lvar.value(), env)?;
        let ident = safe_local_ident(&name);
        let already_bound = env.contains_key(&name);
        let non_copy = !expr.is_str_lit && !matches!(expr.ty, VarType::Scalar(r2r_core::types::ScalarType::I64 | r2r_core::types::ScalarType::I32 | r2r_core::types::ScalarType::F64 | r2r_core::types::ScalarType::Bool) | VarType::U64 | VarType::Unit | VarType::Nil);
        let need_clone = non_copy && !matches!(expr.ty, VarType::TrackedModelRow { .. }) && (lvar.value().as_local_variable_read_node().is_some() || lvar.value().as_call_node().is_some_and(|c| c.receiver().is_some() && c.arguments().is_none() && c.block().is_none()));
        let is_str = expr.ty == VarType::Scalar(r2r_core::types::ScalarType::String);
        let mutate = already_bound && env.get(&name) == Some(&expr.ty) && indent > 4;
        let wl = needs_mut_after(rest, &name, indent);
        env.insert(name.clone(), expr.ty);
        let rhs_raw = strip_outer_parens(&expr.code);
        let rhs_owned = if need_clone && !(already_bound && rhs_raw == ident) {
            if is_str { format!("AsRef::<str>::as_ref(&({rhs_raw})).to_owned()") } else { format!("({rhs_raw}).clone()") }
        } else if is_str && expr.is_str_lit && (mutate || wl) { format!("{rhs_raw}.to_string()") } else { rhs_raw.to_string() };
        let rhs = rhs_owned.as_str();
        if already_bound && rhs == ident { return Some(String::new()); }
        if mutate { return Some(format!("{pad}{ident} = {rhs};\n")); }
        let binding = if wl { format!("mut {ident}") } else { ident };
        return Some(format!("{pad}let {binding} = {rhs};\n"));
    }
    if let Some(if_node) = stmt.as_if_node() { return lower_if_non_final(ctx, &if_node, rest, env, deferred, indent); }
    if let Some(unless_node) = stmt.as_unless_node() {
        let body_stmts: Vec<_> = unless_node.statements().map(|s| s.body().iter().collect()).unwrap_or_default();
        if unless_node.else_clause().is_none() {
            if let Some((var_name, false)) = nil_check(&unless_node.predicate()) {
                if let Some(inner_ty) = env.get(&var_name).and_then(VarType::unwrap_optional) {
                    let (mut body_env, mut body_def) = (env.clone(), BTreeMap::new());
                    body_env.insert(var_name.clone(), inner_ty);
                    let ident = safe_local_ident(&var_name);
                    let pat = if has_write_in(&body_stmts, &var_name) || crate::emit::body_model_dirty::has_mutating_method_call(&body_stmts, &var_name) { format!("Some(mut {ident})") } else if has_read_in(&body_stmts, &var_name) { format!("Some({ident})") } else { "Some(_)".to_string() };
                    if let Some(body_code) = lower_block(ctx, &body_stmts, &mut body_env, &mut body_def, indent + 4, false) {
                        return Some(format!("{pad}if let {pat} = {ident}.clone() {{\n{body_code}{pad}}}\n"));
                    }
                }
            }
        }
        let cond = lower_cond_expr(ctx, &unless_node.predicate(), env)?;
        let (mut body_env, mut body_def) = (env.clone(), BTreeMap::new());
        let body_code = lower_block(ctx, &body_stmts, &mut body_env, &mut body_def, indent + 4, false)?;
        let mut out = format!("{pad}if !({}) {{\n{body_code}{pad}}}", cond.code);
        if let Some(el) = unless_node.else_clause() {
            let es: Vec<_> = el.statements().map(|s| s.body().iter().collect()).unwrap_or_default();
            let (mut ee, mut ed) = (env.clone(), BTreeMap::new());
            let ec = lower_block(ctx, &es, &mut ee, &mut ed, indent + 4, false)?;
            let _ = writeln!(out, " else {{\n{ec}{pad}}}");
        } else { out.push('\n'); }
        return Some(out);
    }
    if let Some(code) = crate::emit::body_web::body_fresh::lower_etag_stmt(ctx, stmt, env, indent) {
        return Some(code);
    }
    if let Some(code) = crate::emit::body_web::body_fresh::lower_fresh_when_sql(ctx, stmt, env, indent) {
        return Some(code);
    }
    if let Some(code) = lower_web_stmt(ctx, stmt, env, indent) {
        return Some(code);
    }
    if let Some(ret_node) = stmt.as_return_node() {
        let arg = ret_node.arguments()?.arguments().iter().next()?;
        let resp = lower_response_stmt(ctx, &arg, env, deferred, 0)?;
        let ret_expr = if with_route_meta(|m| m.in_rescue_unique) { format!("Ok({})", resp.trim()) } else if ctx.in_role_value_block { format!("Err({})", resp.trim()) } else { resp.trim().to_string() };
        return Some(format!("{pad}return {ret_expr};\n"));
    }
    if let Some(call) = stmt.as_call_node() {
        if let Some(role_code) = crate::emit::body_role::try_lower_role_stmt(ctx, &call, env, indent) { return Some(role_code); }
        if let Some(tx_e) = crate::emit::body_sql_ext::try_lower_rails_tx_expr(ctx, &call, env) {
            return Some(format!("{pad}let _ = {};\n", tx_e.code));
        }
        if let Some(tx_code) = crate::emit::body_tx::try_lower_tx_stmt(ctx, &call, env, indent) {
            return Some(tx_code);
        }
        if ctx.in_tx {
            if let Some(raised) = crate::emit::body_tx::try_lower_raise_stmt(ctx, &call, env, &pad) {
                return Some(raised);
            }
        }
        if let Some(expr) = try_lower_db_call(ctx, &call, env).or_else(|| try_lower_model_expr(ctx, &call, env)) {
            return Some(format!("{pad}let _ = {};\n", expr.code));
        }
    }
    lower_rails_non_final_stmt(ctx, stmt, rest, env, deferred, indent)
}

fn lower_if_non_final<'a>(
    ctx: &mut SqlLowerCtx<'_>,
    if_node: &ruby_prism::IfNode<'a>,
    rest: &[ruby_prism::Node<'a>],
    env: &mut BTreeMap<String, VarType>,
    deferred: &BTreeMap<String, DeferredQuery<'a>>,
    indent: usize,
) -> Option<String> {
    let pad = " ".repeat(indent);
    let then_stmts: Vec<_> = if_node.statements().map(|s| s.body().iter().collect()).unwrap_or_default();
    if if_node.subsequent().is_none() {
        if let Some((var_name, false)) = nil_check(&if_node.predicate()) {
            if let Some(inner_ty) = env.get(&var_name).and_then(VarType::unwrap_optional) {
                let mut then_env = env.clone();
                if let Some(resp) = lower_guard_response(ctx, &then_stmts, &mut then_env, deferred, indent + 4) {
                    let ident = safe_local_ident(&var_name);
                    let bind = if needs_mut_after(rest, &var_name, indent) { format!("mut {ident}") } else { ident.clone() };
                    env.insert(var_name, inner_ty);
                    return Some(format!("{pad}let Some({bind}) = {ident} else {{\n{resp}{pad}}};\n"));
                }
            }
        }
    }
    let cond = lower_cond_expr(ctx, &if_node.predicate(), env)?;
    let mut then_env = env.clone();
    let mut td = BTreeMap::new();
    let then_code = lower_block(ctx, &then_stmts, &mut then_env, &mut td, indent + 4, false)?;
    let mut out = format!("{pad}if {} {{\n{then_code}{pad}}}", strip_outer_parens(&cond.code));
    if let Some(sub) = if_node.subsequent() {
        if let Some(elsif_n) = sub.as_if_node() {
            let mut elsif_env = env.clone();
            let elsif_code = lower_if_non_final(ctx, &elsif_n, rest, &mut elsif_env, deferred, indent)?;
            let _ = write!(out, " else {}", elsif_code.trim_start());
        } else {
            let else_stmts: Vec<_> = sub.as_else_node()?.statements().map(|s| s.body().iter().collect()).unwrap_or_default();
            let (mut else_env, mut ed) = (env.clone(), BTreeMap::new());
            let else_code = lower_block(ctx, &else_stmts, &mut else_env, &mut ed, indent + 4, false)?;
            let _ = writeln!(out, " else {{\n{else_code}{pad}}}");
        }
    } else { out.push('\n'); }
    Some(out)
}

fn lower_guard_response<'a>(
    ctx: &mut SqlLowerCtx<'_>,
    stmts: &[ruby_prism::Node<'a>],
    env: &mut BTreeMap<String, VarType>,
    deferred: &BTreeMap<String, DeferredQuery<'a>>,
    indent: usize,
) -> Option<String> {
    if stmts.is_empty() { return None; }
    let pad = " ".repeat(indent);
    if stmts.len() == 1 {
        let code = lower_response_stmt(ctx, &stmts[0], env, deferred, 0)?;
        let ret_expr = if with_route_meta(|m| m.in_rescue_unique) { format!("Ok({})", code.trim()) } else if ctx.in_role_value_block { format!("Err({})", code.trim()) } else { code.trim().to_string() };
        return Some(format!("{pad}return {ret_expr};\n"));
    }
    let last = stmts.len() - 1;
    let ret = stmts[last].as_return_node()?;
    let arg = ret.arguments()?.arguments().iter().next()?;
    let mut out = String::new();
    let mut gdef = BTreeMap::new();
    for i in 0..last {
        out.push_str(&lower_non_final_stmt(ctx, &stmts[i], &stmts[i + 1..], env, &mut gdef, indent)?);
    }
    let code = lower_response_stmt(ctx, &arg, env, deferred, 0)?;
    let ret_expr = if with_route_meta(|m| m.in_rescue_unique) { format!("Ok({})", code.trim()) } else if ctx.in_role_value_block { format!("Err({})", code.trim()) } else { code.trim().to_string() };
    out.push_str(&format!("{pad}return {ret_expr};\n"));
    Some(out)
}

pub(crate) fn lower_response_stmt<'a>(
    ctx: &mut SqlLowerCtx<'_>,
    node: &ruby_prism::Node<'a>,
    env: &mut BTreeMap<String, VarType>,
    deferred: &BTreeMap<String, DeferredQuery<'a>>,
    indent: usize,
) -> Option<String> {
    if let Some(ret) = node.as_return_node() {
        let arg = ret.arguments()?.arguments().iter().next()?;
        return lower_response_stmt(ctx, &arg, env, deferred, indent);
    }
    if let Some(if_node) = node.as_if_node() {
        return lower_if_response(ctx, &if_node, env, deferred, indent);
    }
    if let Some(unless_node) = node.as_unless_node() {
        return lower_unless_response(ctx, &unless_node, env, deferred, indent);
    }
    if let Some(call) = node.as_call_node() {
        if let Some(role) = crate::emit::body_role::try_lower_role_final(ctx, &call, env, &mut BTreeMap::new(), indent) { return Some(role); }
        if let Some((view_name, html_kw)) = match_html_render_call(&call) {
            let simple_stream = !html_kw.contains_key("from") && !html_kw.contains_key("headers") && !html_kw.contains_key("content_type") && !html_kw.contains_key("frame_layout") && !html_kw.contains_key("partial") && !env.keys().any(|k| k.starts_with('@')) && !env.values().any(|v| matches!(v, VarType::Flash)) && !crate::emit::view_bridge::sql_view_needs_system_locals(ctx.ir);
            if simple_stream {
                if let Some(status) = match html_kw.get("status") { Some(n) => parse_status_code(n), None => Some(200) } {
                    if let Some(h) = lower_html_render(ctx, &view_name, &html_kw, status, env, deferred, indent) {
                        return Some(h);
                    }
                }
            }
        }
    }
    if let Some(rails) = lower_rails_response_stmt(ctx, node, env, deferred, indent) {
        return Some(rails);
    }
    let call = node.as_call_node()?;
    if let Some(extra) = lower_web_response(ctx, &call, env, indent) {
        return Some(extra);
    }
    if call.receiver().is_some() || call.block().is_some() || call.name().as_slice() != b"render" { return None; }
    let (pos, kw) = split_call_args(&call)?;
    let status = match kw.get("status") { Some(n) => parse_status_code(n)?, None => 200 };
    if let Some((view_name, html_kw)) = match_html_render_call(&call) {
        return lower_html_render(ctx, &view_name, &html_kw, status, env, deferred, indent);
    }
    if !pos.is_empty() { return None; }
    let pad = " ".repeat(indent);
    if let Some(json_node) = kw.get("json") {
        if let Some(streamed) = try_lower_serializer_render(ctx, json_node, status, env, deferred, indent) {
            return Some(streamed);
        }
        let payload = lower_json_expr(ctx, json_node, env)?;
        return Some(format!(
            "{pad}(\n{pad}    axum::http::StatusCode::from_u16({status}).unwrap_or(axum::http::StatusCode::OK),\n{pad}    axum::Json({payload}),\n{pad})\n{pad}    .into_response()"
        ));
    }
    if let Some(plain_node) = kw.get("plain") {
        let expr = lower_expr(ctx, plain_node, env)?;
        return Some(format!(
            "{pad}(\n{pad}    axum::http::StatusCode::from_u16({status}).unwrap_or(axum::http::StatusCode::OK),\n{pad}    [(axum::http::header::CONTENT_TYPE, \"text/plain; charset=utf-8\")],\n{pad}    {},\n{pad})\n{pad}    .into_response()",
            expr.code
        ));
    }
    None
}

fn emit_opt_match<'a>(
    ctx: &mut SqlLowerCtx<'_>,
    var_name: &str,
    inner_ty: VarType,
    none_stmts: &[ruby_prism::Node<'a>],
    some_stmts: &[ruby_prism::Node<'a>],
    env: &BTreeMap<String, VarType>,
    indent: usize,
) -> Option<String> {
    let (pad, arm_pad) = (" ".repeat(indent), " ".repeat(indent + 4));
    let ident = safe_local_ident(var_name);
    let (mut none_env, mut nd) = (env.clone(), BTreeMap::new());
    let none_code = lower_block(ctx, none_stmts, &mut none_env, &mut nd, indent + 8, true)?;
    let (mut some_env, mut sd) = (env.clone(), BTreeMap::new());
    some_env.insert(var_name.to_string(), inner_ty);
    let some_code = lower_block(ctx, some_stmts, &mut some_env, &mut sd, indent + 8, true)?;
    let some_pat = if has_write_in(some_stmts, var_name) { format!("Some(mut {ident})") } else if has_read_in(some_stmts, var_name) { format!("Some({ident})") } else { "Some(_)".to_string() };
    Some(format!("{pad}match {ident} {{\n{arm_pad}None => {{\n{none_code}{arm_pad}}}\n{arm_pad}{some_pat} => {{\n{some_code}{arm_pad}}}\n{pad}}}"))
}

fn try_fused_find_branches<'a>(
    ctx: &mut SqlLowerCtx<'_>,
    var_name: &str,
    none_s: &[ruby_prism::Node<'a>],
    some_s: &[ruby_prism::Node<'a>],
    env: &BTreeMap<String, VarType>,
    deferred: &BTreeMap<String, DeferredQuery<'a>>,
    indent: usize,
) -> Option<String> {
    let DeferredQuery::ModelChain(rhs) = deferred.get(var_name)? else { return None; };
    if some_s.len() != 1 { return None; }
    let (ser, status) = extract_render_one_of_var(ctx.ir, &some_s[0], var_name)?;
    let chain = parse_model_chain(rhs, &ctx.ir.sql).ok()??;
    let (mut none_env, mut nd) = (env.clone(), BTreeMap::new());
    let none_code = lower_block(ctx, none_s, &mut none_env, &mut nd, indent + 8, true)?;
    emit_fused_find_with_ref(ctx, ser, &chain, status, &none_code, env, indent)
}

fn lower_if_response<'a>(
    ctx: &mut SqlLowerCtx<'_>,
    if_node: &ruby_prism::IfNode<'a>,
    env: &mut BTreeMap<String, VarType>,
    deferred: &BTreeMap<String, DeferredQuery<'a>>,
    indent: usize,
) -> Option<String> {
    let pad = " ".repeat(indent);
    let then_stmts: Vec<_> = if_node.statements().map(|s| s.body().iter().collect()).unwrap_or_default();
    let Some(sub) = if_node.subsequent() else {
        if crate::emit::body_web::body_fresh::is_stale_call(&if_node.predicate()) {
            let cond = lower_cond_expr(ctx, &if_node.predicate(), env)?;
            let (mut then_env, mut td) = (env.clone(), BTreeMap::new());
            let then_code = lower_block(ctx, &then_stmts, &mut then_env, &mut td, indent + 4, true)?;
            return Some(format!("{pad}if {} {{\n{then_code}{pad}}} else {{\n{pad}    crate::web_runtime::r2r_not_modified_response()\n{pad}}}", strip_outer_parens(&cond.code)));
        }
        return None;
    };
    if let Some((var_name, negated)) = nil_check(&if_node.predicate()) {
        if let Some(else_node) = sub.as_else_node() {
            let else_stmts: Vec<_> = else_node.statements().map(|s| s.body().iter().collect()).unwrap_or_default();
            let (none_s, some_s) = if negated { (&else_stmts, &then_stmts) } else { (&then_stmts, &else_stmts) };
            if let Some(fused) = try_fused_find_branches(ctx, &var_name, none_s, some_s, env, deferred, indent) {
                return Some(fused);
            }
            if let Some(inner_ty) = env.get(&var_name).and_then(VarType::unwrap_optional) {
                return emit_opt_match(ctx, &var_name, inner_ty, none_s, some_s, env, indent);
            }
        }
    }
    let cond = lower_cond_expr(ctx, &if_node.predicate(), env)?;
    let (mut then_env, mut td) = (env.clone(), BTreeMap::new());
    let then_code = lower_block(ctx, &then_stmts, &mut then_env, &mut td, indent + 4, true)?;
    if let Some(else_node) = sub.as_else_node() {
        let else_stmts: Vec<_> = else_node.statements().map(|s| s.body().iter().collect()).unwrap_or_default();
        let (mut else_env, mut ed) = (env.clone(), BTreeMap::new());
        let else_code = lower_block(ctx, &else_stmts, &mut else_env, &mut ed, indent + 4, true)?;
        Some(format!("{pad}if {} {{\n{then_code}{pad}}} else {{\n{else_code}{pad}}}", strip_outer_parens(&cond.code)))
    } else if let Some(elsif_node) = sub.as_if_node() {
        let mut elsif_env = env.clone();
        let elsif_code = lower_if_response(ctx, &elsif_node, &mut elsif_env, deferred, indent)?;
        Some(format!("{pad}if {} {{\n{then_code}{pad}}} else {}", strip_outer_parens(&cond.code), elsif_code.trim_start()))
    } else { None }
}

fn lower_unless_response<'a>(
    ctx: &mut SqlLowerCtx<'_>,
    unless_node: &ruby_prism::UnlessNode<'a>,
    env: &mut BTreeMap<String, VarType>,
    deferred: &BTreeMap<String, DeferredQuery<'a>>,
    indent: usize,
) -> Option<String> {
    let pad = " ".repeat(indent);
    let then_stmts: Vec<_> = unless_node.statements().map(|s| s.body().iter().collect()).unwrap_or_default();
    let else_stmts: Vec<_> = unless_node.else_clause()?.statements().map(|s| s.body().iter().collect()).unwrap_or_default();
    if let Some((var_name, false)) = nil_check(&unless_node.predicate()) {
        if let Some(fused) = try_fused_find_branches(ctx, &var_name, &else_stmts, &then_stmts, env, deferred, indent) {
            return Some(fused);
        }
        if let Some(inner_ty) = env.get(&var_name).and_then(VarType::unwrap_optional) {
            return emit_opt_match(ctx, &var_name, inner_ty, &else_stmts, &then_stmts, env, indent);
        }
    }
    let cond = lower_cond_expr(ctx, &unless_node.predicate(), env)?;
    let (mut then_env, mut td) = (env.clone(), BTreeMap::new());
    let then_code = lower_block(ctx, &then_stmts, &mut then_env, &mut td, indent + 4, true)?;
    let (mut else_env, mut ed) = (env.clone(), BTreeMap::new());
    let else_code = lower_block(ctx, &else_stmts, &mut else_env, &mut ed, indent + 4, true)?;
    Some(format!("{pad}if !({}) {{\n{then_code}{pad}}} else {{\n{else_code}{pad}}}", cond.code))
}
