use crate::emit::body::{parse_status_code, rust_str, safe_local_ident, split_call_args};
use crate::emit::services::{build_service_input_fields, coerce_expr, match_service_call};
use crate::ir::{AxumIr, ParamSource, ParamsSpec, RouteSpec};
use crate::ir_packs::ServiceType;
use r2r_core::prism_util;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

/// Returns `true` when a route body invokes a declarative service, interactor, or organizer.
pub fn should_use_service_lowerer(ir: &AxumIr, route: &RouteSpec) -> bool {
    if !ir.has_services() {
        return false;
    }
    let b = &route.body_source;
    if b.contains("call_service") {
        return true;
    }
    ir.packs_cfg.services.iter().any(|s| {
        let bare = s.name.rsplit_once("::").map(|(_, r)| r).unwrap_or(&s.name);
        b.contains(&format!("{}.call", s.name)) || b.contains(&format!("{bare}.call"))
    })
}

struct RouteSvcCtx<'a> {
    ir: &'a AxumIr,
    pspec: Option<&'a ParamsSpec>,
    path_params: Vec<String>,
    used_path_params: BTreeSet<String>,
    uses_query: bool,
    uses_json: bool,
    uses_form: bool,
    locals: BTreeMap<String, ServiceType>,
}

/// Emit a complete Axum handler for a route invoking declarative services.
pub fn try_emit_service_route_handler(ir: &AxumIr, hname: &str, route: &RouteSpec) -> Option<String> {
    let trimmed = route.body_source.trim();
    if trimmed.is_empty() {
        return None;
    }
    let wrapped = format!("__r2r_route {trimmed}");
    let parsed = ruby_prism::parse(wrapped.as_bytes());
    if parsed.errors().next().is_some() {
        return None;
    }
    let call = parsed.node().as_program_node()?.statements().body().iter().next()?.as_call_node()?;
    let stmts: Vec<ruby_prism::Node<'_>> = call.block()?.as_block_node()?.body()?.as_statements_node()?.body().iter().collect();
    if stmts.is_empty() {
        return None;
    }

    let mut ctx = RouteSvcCtx {
        ir,
        pspec: route.params.as_deref().and_then(|p| ir.find_params(p)),
        path_params: route.path_params(),
        used_path_params: BTreeSet::new(),
        uses_query: false,
        uses_json: false,
        uses_form: false,
        locals: BTreeMap::new(),
    };
    let mut body = String::new();
    if ir.sql.database.is_some() {
        body.push_str("    let __svc_state = crate::services::AppState::new(db.clone());\n");
    } else {
        body.push_str("    let __svc_state = crate::services::AppState;\n");
    }
    for stmt in &stmts[..stmts.len() - 1] {
        lower_route_stmt(&mut ctx, stmt, &mut body)?;
    }
    lower_route_tail(&mut ctx, &stmts[stmts.len() - 1], &mut body)?;

    let mut args = Vec::new();
    if ir.sql.database.is_some() {
        args.push("axum::extract::State(db): axum::extract::State<std::sync::Arc<crate::db::DbHandle>>".to_string());
    }
    if !ctx.path_params.is_empty() && !ctx.used_path_params.is_empty() {
        if ctx.path_params.len() == 1 {
            let p = &ctx.path_params[0];
            args.push(format!("axum::extract::Path(path_{p}): axum::extract::Path<String>"));
        } else {
            let names: Vec<String> = ctx.path_params.iter().map(|p| {
                if ctx.used_path_params.contains(p) { format!("path_{p}") } else { format!("_path_{p}") }
            }).collect();
            let tys = vec!["String"; ctx.path_params.len()].join(", ");
            args.push(format!("axum::extract::Path(({})): axum::extract::Path<({tys})>", names.join(", ")));
        }
    }
    if ctx.uses_query {
        let pn = &ctx.pspec?.name;
        args.push(format!("axum::extract::Query(query_params): axum::extract::Query<{pn}>"));
    }
    if ctx.uses_form {
        let pn = &ctx.pspec?.name;
        args.push(format!("axum::Form(form_params): axum::Form<{pn}>"));
    }
    if ctx.uses_json {
        let pn = &ctx.pspec?.name;
        args.push(format!("axum::Json(json_params): axum::Json<{pn}>"));
    }

    let mut out = String::new();
    let _ = writeln!(out, "pub async fn {hname}({}) -> axum::response::Response {{", args.join(", "));
    out.push_str(&body);
    out.push_str("}\n");
    Some(out)
}

fn lower_route_stmt(ctx: &mut RouteSvcCtx<'_>, node: &ruby_prism::Node<'_>, out: &mut String) -> Option<()> {
    if let Some(lvar) = node.as_local_variable_write_node() {
        let name = std::str::from_utf8(lvar.name().as_slice()).ok()?.to_string();
        let ident = safe_local_ident(&name);
        if let Some(call) = lvar.value().as_call_node() {
            if let Some((target, kw)) = match_service_call(ctx.ir, None, &call) {
                let fields = build_service_input_fields(target, &kw, |v| lower_route_expr(ctx, v))?;
                let _ = writeln!(
                    out,
                    "    let {ident} = match crate::services::{}(&__svc_state, crate::services::{} {{ {} }}).await {{\n        Ok(v) => v,\n        Err(e) => return axum::response::IntoResponse::into_response(e),\n    }};",
                    target.fn_name(), target.input_struct_name(), fields.join(", ")
                );
                ctx.locals.insert(name, target.output);
                return Some(());
            }
        }
        let (e, ty) = lower_route_expr(ctx, &lvar.value())?;
        ctx.locals.insert(name, ty);
        let _ = writeln!(out, "    let {ident} = {e};");
        return Some(());
    }
    if let Some(call) = node.as_call_node() {
        if let Some((target, kw)) = match_service_call(ctx.ir, None, &call) {
            let fields = build_service_input_fields(target, &kw, |v| lower_route_expr(ctx, v))?;
            let _ = writeln!(
                out,
                "    if let Err(e) = crate::services::{}(&__svc_state, crate::services::{} {{ {} }}).await {{\n        return axum::response::IntoResponse::into_response(e);\n    }}",
                target.fn_name(), target.input_struct_name(), fields.join(", ")
            );
            return Some(());
        }
    }
    None
}

fn lower_route_tail(ctx: &mut RouteSvcCtx<'_>, node: &ruby_prism::Node<'_>, out: &mut String) -> Option<()> {
    if let Some(call) = node.as_call_node() {
        if let Some((target, kw)) = match_service_call(ctx.ir, None, &call) {
            let fields = build_service_input_fields(target, &kw, |v| lower_route_expr(ctx, v))?;
            let ok_resp = if target.output == ServiceType::String {
                "(axum::http::StatusCode::OK, v).into_response()"
            } else {
                "axum::Json(v).into_response()"
            };
            let _ = writeln!(
                out,
                "    match crate::services::{}(&__svc_state, crate::services::{} {{ {} }}).await {{\n        Ok(v) => {ok_resp},\n        Err(e) => axum::response::IntoResponse::into_response(e),\n    }}",
                target.fn_name(), target.input_struct_name(), fields.join(", ")
            );
            return Some(());
        }
        let cname = std::str::from_utf8(call.name().as_slice()).ok()?;
        let (pos, kw) = split_call_args(&call)?;
        let status_code = kw.get("status").and_then(parse_status_code).unwrap_or(200);
        if call.receiver().is_none() && matches!(cname, "json" | "render_json") {
            let (e, _) = if let Some(p0) = pos.first() {
                lower_route_expr(ctx, p0)?
            } else {
                let mut pairs = Vec::new();
                for (k, v) in &kw {
                    if k == "status" { continue; }
                    let (ve, _) = lower_route_expr(ctx, v)?;
                    pairs.push(format!("{}: {ve}", rust_str(k)));
                }
                (format!("serde_json::json!({{ {} }})", pairs.join(", ")), ServiceType::Json)
            };
            let _ = writeln!(
                out,
                "    (axum::http::StatusCode::from_u16({status_code}).unwrap_or(axum::http::StatusCode::OK), axum::Json({e})).into_response()"
            );
            return Some(());
        }
        if call.receiver().is_none() && matches!(cname, "text" | "plain") {
            let (e, ty) = lower_route_expr(ctx, pos.first()?)?;
            let s = coerce_expr(&e, ty, ServiceType::String);
            let _ = writeln!(
                out,
                "    (axum::http::StatusCode::from_u16({status_code}).unwrap_or(axum::http::StatusCode::OK), {s}).into_response()"
            );
            return Some(());
        }
    }
    let (e, ty) = lower_route_expr(ctx, node)?;
    if ty == ServiceType::String {
        let _ = writeln!(out, "    (axum::http::StatusCode::OK, {e}).into_response()");
    } else {
        let _ = writeln!(out, "    axum::Json({e}).into_response()");
    }
    Some(())
}

fn lower_route_expr(ctx: &mut RouteSvcCtx<'_>, node: &ruby_prism::Node<'_>) -> Option<(String, ServiceType)> {
    if let Some(s) = prism_util::as_string(node) {
        return Some((format!("String::from({})", rust_str(&s)), ServiceType::String));
    }
    if let Some(s) = prism_util::as_symbol_or_string(node) {
        return Some((format!("String::from({})", rust_str(&s)), ServiceType::String));
    }
    if let Some(n) = prism_util::as_i64(node) {
        return Some((format!("{n}i64"), ServiceType::I64));
    }
    if let Some(f) = prism_util::as_f64(node) {
        return Some((format!("{f:?}f64"), ServiceType::F64));
    }
    if let Some(b) = prism_util::as_bool(node) {
        return Some((b.to_string(), ServiceType::Bool));
    }
    if let Some(lv) = node.as_local_variable_read_node() {
        let name = std::str::from_utf8(lv.name().as_slice()).ok()?;
        if let Some(&ty) = ctx.locals.get(name) {
            let ident = safe_local_ident(name);
            let expr = if ty.is_copy() { ident } else { format!("{ident}.clone()") };
            return Some((expr, ty));
        }
    }
    if let Some(h) = node.as_hash_node() {
        let mut pairs = Vec::new();
        for elem in h.elements().iter() {
            let assoc = elem.as_assoc_node()?;
            let k = prism_util::as_symbol_or_string(&assoc.key())?;
            let (v, _) = lower_route_expr(ctx, &assoc.value())?;
            pairs.push(format!("{}: {v}", rust_str(&k)));
        }
        return Some((format!("serde_json::json!({{ {} }})", pairs.join(", ")), ServiceType::Json));
    }
    if let Some(call) = node.as_call_node() {
        if call.name().as_slice() == b"[]" {
            if let Some(recv) = call.receiver().and_then(|r| r.as_call_node()) {
                if recv.receiver().is_none() && recv.name().as_slice() == b"params" {
                    let arg = call.arguments()?.arguments().iter().next()?;
                    let field = prism_util::as_symbol_or_string(&arg)?;
                    if ctx.path_params.iter().any(|p| p == &field) {
                        ctx.used_path_params.insert(field.clone());
                        return Some((format!("path_{field}.clone()"), ServiceType::String));
                    }
                    if let Some(ps) = ctx.pspec {
                        if let Some(pf) = ps.fields.iter().find(|f| f.name == field) {
                            let st = ServiceType::from_dsl(pf.ty.as_dsl()).unwrap_or(ServiceType::String);
                            let prefix = match pf.source {
                                ParamSource::Query => { ctx.uses_query = true; "query_params" }
                                ParamSource::Json => { ctx.uses_json = true; "json_params" }
                                ParamSource::Form => { ctx.uses_form = true; "form_params" }
                                _ => return None,
                            };
                            let expr = if st.is_copy() && !pf.optional {
                                format!("{prefix}.{}", pf.name)
                            } else {
                                format!("{prefix}.{}.clone()", pf.name)
                            };
                            return Some((expr, st));
                        }
                    }
                }
            }
        }
    }
    None
}
