//! Route-level metadata, rescue_from resolution, raw form/query binding, current preludes, and SQL handler assembly.

use crate::emit::body::{rust_str, safe_local_ident};
use crate::emit::body_sql_expr::{SqlLowerCtx, VarType};
use crate::ir::{ParamFieldSpec, ParamSource, RouteSpec};
use r2r_core::types::ScalarType;
use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

#[derive(Debug, Clone, Default)]
pub(crate) struct RouteLowerMeta {
    pub(crate) not_found_resp: Option<String>,
    pub(crate) in_rescue_unique: bool,
    pub(crate) in_route_handler: bool,
}

thread_local! {
    static ROUTE_META: RefCell<RouteLowerMeta> = RefCell::new(RouteLowerMeta::default());
}

pub(crate) fn set_route_meta(meta: RouteLowerMeta) {
    ROUTE_META.with(|m| *m.borrow_mut() = meta);
}

pub(crate) fn with_route_meta<R>(f: impl FnOnce(&RouteLowerMeta) -> R) -> R {
    ROUTE_META.with(|m| f(&m.borrow()))
}

pub(crate) fn set_in_rescue_unique(val: bool) -> bool {
    ROUTE_META.with(|m| {
        let mut b = m.borrow_mut();
        let prev = b.in_rescue_unique;
        b.in_rescue_unique = val;
        prev
    })
}

pub(crate) fn set_in_route_handler(val: bool) -> bool {
    ROUTE_META.with(|m| {
        let mut b = m.borrow_mut();
        let prev = b.in_route_handler;
        b.in_route_handler = val;
        prev
    })
}

pub(crate) fn not_found_response_expr() -> String {
    with_route_meta(|m| {
        m.not_found_resp.clone().unwrap_or_else(|| "axum::http::StatusCode::NOT_FOUND.into_response()".to_string())
    })
}

/// Resolve a controller rescue_from(ActiveRecord::RecordNotFound) handler for route if declared, else app not_found.
pub(crate) fn resolve_route_not_found_resp(ctx: &mut SqlLowerCtx<'_>, route: &RouteSpec) -> Option<String> {
    let mut matched_rescue: Option<String> = None;
    for ctrl in &ctx.ir.controllers {
        if let Some(ref rc) = route.controller {
            if &ctrl.name != rc { continue; }
        }
        let Some(extras) = ctx.ir.cp5c.controller_extras.get(&ctrl.name) else { continue };
        let Some(resc) = extras.rescues.iter().find(|r| r.exception == "not_found" || r.exception.contains("RecordNotFound")) else { continue; };
        let is_owner = route.controller.as_deref() == Some(ctrl.name.as_str()) || ctrl.before_actions.iter().any(|ba| {
            ba.provides.is_some()
                && ctrl.defs.iter().find(|d| d.name == ba.method).is_some_and(|d| {
                    let needle = d.body_source.lines().last().unwrap_or("").trim();
                    needle.len() >= 12 && needle.contains('(') && route.body_source.contains(needle)
                })
        }) || ctrl.defs.iter().any(|d| {
            route.renders_view.as_deref().is_some_and(|v| {
                d.body_source.contains(&format!("render :{v}"))
                    || d.body_source.contains(&format!("render(:{v}"))
                    || d.body_source.contains(&format!("render \"{v}\""))
                    || d.body_source.contains(&format!("render(\"{v}\""))
            })
        });
        if is_owner { matched_rescue = Some(resc.body_source.clone()); break; }
    }
    let raw = matched_rescue.or_else(|| ctx.ir.not_found.as_ref().map(|nf| nf.body_source.clone()))?;
    let mut body = raw.trim().to_string();
    if let Some(inner) = body.strip_prefix('{').and_then(|s| s.strip_suffix('}')) {
        body = inner.trim().to_string();
    } else if let Some(inner) = body.strip_prefix("do").and_then(|s| s.strip_suffix("end")) {
        body = inner.trim().to_string();
    }
    for (k, msg) in &ctx.ir.cp5c.alert_map {
        body = body.replace(&format!("alert: :{k}"), &format!("alert: {}", rust_str(msg)));
    }
    for (k, msg) in &ctx.ir.cp5c.notice_map {
        body = body.replace(&format!("notice: :{k}"), &format!("notice: {}", rust_str(msg)));
    }
    let wrapped = format!("__r2r_rescue do\n{body}\nend");
    let parsed = ruby_prism::parse(wrapped.as_bytes());
    let prog = parsed.node().as_program_node()?;
    let call = prog.statements().body().iter().next()?.as_call_node()?;
    let stmts: Vec<_> = call.block()?.as_block_node()?.body()?.as_statements_node()?.body().iter().collect();
    if stmts.len() != 1 { return None; }
    let mut env = BTreeMap::new();
    let def = BTreeMap::new();
    crate::emit::body_sql_stmts::lower_rails_response_stmt(ctx, &stmts[0], &mut env, &def, 0)
        .or_else(|| stmts[0].as_call_node().and_then(|c| crate::emit::body_sql_web::lower_web_response(ctx, &c, &env, 0)))
        .map(|s| s.trim().to_string())
}

/// True when the route must parse form/multipart/query fields from raw bytes::Bytes.
pub(crate) fn needs_raw_body_form_parsing(ctx: &SqlLowerCtx<'_>, body_code: &str) -> bool {
    let has_complex_pspec = ctx.pspec.is_some_and(|ps| {
        ps.fields.iter().any(|f| {
            f.source == ParamSource::Form && (f.is_upload || f.list || ctx.ir.cp5c.merge_query_params)
        })
    });
    has_complex_pspec
        || body_code.contains("__raw_body")
        || body_code.contains("__multipart")
        || body_code.contains("__form_fields")
        || body_code.contains("__form_multi")
}

fn emit_raw_form_field_binding(out: &mut String, f: &ParamFieldSpec, body_code: &str) {
    let var = format!("__pf_{}", f.name);
    if !body_code.contains(&var) { return; }
    let wire = f.wire_name.as_deref().unwrap_or(&f.name);
    let wl = rust_str(wire);
    let nl = rust_str(&f.name);
    let strict_wire = f.wire_name.is_some();
    if f.is_upload {
        let flookup = if strict_wire { format!("m.files.get({wl}).cloned()") } else { format!("m.files.get({wl}).or_else(|| m.files.get({nl})).cloned()") };
        let _ = writeln!(out, "    let {var}: Option<crate::web_runtime::UploadedFile> = __multipart.as_ref().and_then(|m| {flookup});");
        return;
    }
    if f.list {
        let bare = wire.trim_end_matches("[]");
        let bl = rust_str(bare);
        let parse_map = match f.ty {
            ScalarType::I64 => ".filter_map(|s| s.trim().parse::<i64>().ok())",
            ScalarType::I32 => ".filter_map(|s| s.trim().parse::<i32>().ok())",
            ScalarType::F64 => ".filter_map(|s| s.trim().parse::<f64>().ok())",
            ScalarType::Bool => ".map(|s| matches!(s.as_str(), \"1\" | \"true\" | \"on\"))",
            ScalarType::String => ".cloned()",
        };
        let mlookup = if strict_wire { format!("__form_multi.get({wl}).or_else(|| __form_multi.get({bl}))") } else { format!("__form_multi.get({wl}).or_else(|| __form_multi.get({bl})).or_else(|| __form_multi.get({nl}))") };
        let _ = writeln!(out, "    let {var}: Vec<{}> = {mlookup}.map(|v| v.iter(){parse_map}.collect()).unwrap_or_default();", f.ty.as_rust());
        return;
    }
    let lookup = if strict_wire { format!("__form_fields.get({wl}).cloned()") } else { format!("__form_fields.get({wl}).or_else(|| __form_fields.get({nl})).cloned()") };
    if f.optional {
        match f.ty {
            ScalarType::String => { let _ = writeln!(out, "    let {var}: Option<String> = {lookup};"); }
            _ => { let ty = f.ty.as_rust(); let _ = writeln!(out, "    let {var}: Option<{ty}> = {lookup}.and_then(|s| s.trim().parse::<{ty}>().ok());"); }
        }
    } else {
        match f.ty {
            ScalarType::String => { let def = rust_str(f.default.as_deref().unwrap_or("")); let _ = writeln!(out, "    let {var}: String = {lookup}.unwrap_or_else(|| {def}.to_string());"); }
            _ => { let ty = f.ty.as_rust(); let def = f.default.as_deref().unwrap_or("0"); let _ = writeln!(out, "    let {var}: {ty} = {lookup}.and_then(|s| s.trim().parse::<{ty}>().ok()).unwrap_or({def});"); }
        }
    }
}

fn emit_raw_query_field_binding(out: &mut String, f: &ParamFieldSpec, body_code: &str) {
    let var = format!("__pq_{}", f.name);
    if !body_code.contains(&var) { return; }
    let wire = f.wire_name.as_deref().unwrap_or(&f.name);
    let wl = rust_str(wire);
    let lookup = format!("crate::web_runtime::query_param_value(uri.query(), {wl})");
    if f.optional {
        match f.ty {
            ScalarType::String => { let _ = writeln!(out, "    let {var}: Option<String> = {lookup};"); }
            _ => { let ty = f.ty.as_rust(); let _ = writeln!(out, "    let {var}: Option<{ty}> = {lookup}.and_then(|s| s.trim().parse::<{ty}>().ok());"); }
        }
    } else {
        match f.ty {
            ScalarType::String => { let def = rust_str(f.default.as_deref().unwrap_or("")); let _ = writeln!(out, "    let {var}: String = {lookup}.unwrap_or_else(|| {def}.to_string());"); }
            _ => { let ty = f.ty.as_rust(); let def = f.default.as_deref().unwrap_or("0"); let _ = writeln!(out, "    let {var}: {ty} = {lookup}.and_then(|s| s.trim().parse::<{ty}>().ok()).unwrap_or({def});"); }
        }
    }
}

fn emit_current_prelude(out: &mut String, ctx: &mut SqlLowerCtx<'_>, body_code: &str) -> Option<()> {
    let currents = ctx.ir.cp5c.currents.clone();
    if currents.is_empty() { return Some(()); }
    let mut needed = vec![false; currents.len()];
    for (i, c) in currents.iter().enumerate() {
        if body_code.contains(&format!("__cur_{}", c.name)) { needed[i] = true; }
    }
    for _ in 0..currents.len() {
        for i in 0..currents.len() {
            if !needed[i] { continue; }
            for (j, other) in currents.iter().enumerate() {
                if currents[i].body_source.contains(&format!("current(:{})", other.name))
                    || currents[i].body_source.contains(&other.reader)
                { needed[j] = true; }
            }
        }
    }
    for (i, c) in currents.iter().enumerate() {
        if !needed[i] { continue; }
        let rec_name = c.returns.as_deref().map(|r| r.trim_end_matches('?'));
        let rust_opt_ty = match rec_name {
            Some(r) if ctx.ir.sql.records.iter().any(|rec| rec.name == r) => format!("Option<crate::db::{r}>"),
            Some("i64") => "Option<i64>".to_string(),
            Some("bool") => "Option<bool>".to_string(),
            _ => "Option<String>".to_string(),
        };
        let wrapped = format!("__r2r_cur {}", c.body_source);
        let parsed = ruby_prism::parse(wrapped.as_bytes());
        let stmts: Vec<_> = parsed.node().as_program_node()
            .and_then(|p| p.statements().body().iter().next())
            .and_then(|s| s.as_call_node()).and_then(|cn| cn.block())
            .and_then(|b| b.as_block_node()).and_then(|bn| bn.body())
            .and_then(|b| b.as_statements_node()).map(|s| s.body().iter().collect()).unwrap_or_default();
        if stmts.is_empty() {
            let _ = writeln!(out, "    let __cur_{}: {rust_opt_ty} = None;", c.name);
            continue;
        }
        let mut cenv = BTreeMap::new();
        let mut lines = String::new();
        let last = stmts.len() - 1;
        let mut ok = true;
        for (si, st) in stmts.iter().enumerate() {
            if si == last {
                if let Some(expr) = lower_current_tail(ctx, st, &cenv) {
                    let _ = writeln!(lines, "        {expr}");
                } else { ok = false; }
            } else if let Some(lv) = st.as_local_variable_write_node() {
                if let (Ok(vn), Some(e)) = (std::str::from_utf8(lv.name().as_slice()), crate::emit::body_sql_expr::lower_expr(ctx, &lv.value(), &cenv)) {
                    let ident = safe_local_ident(vn);
                    let _ = writeln!(lines, "        let {ident} = {};", e.code);
                    cenv.insert(vn.to_string(), e.ty);
                } else { ok = false; }
            } else { ok = false; }
        }
        if ok {
            let _ = writeln!(out, "    let __cur_{}: {rust_opt_ty} = {{\n{lines}    }};", c.name);
        } else {
            let _ = writeln!(out, "    let __cur_{}: {rust_opt_ty} = None;", c.name);
        }
    }
    Some(())
}

fn lower_current_tail(ctx: &mut SqlLowerCtx<'_>, node: &ruby_prism::Node<'_>, env: &BTreeMap<String, VarType>) -> Option<String> {
    if let Some(if_n) = node.as_if_node() {
        let cond = crate::emit::body_sql_web::lower_cond_expr(ctx, &if_n.predicate(), env)?;
        let t_node = if_n.statements()?.body().iter().next()?;
        let e_node = if_n.subsequent()?.as_else_node()?.statements()?.body().iter().next()?;
        let t_code = if t_node.as_nil_node().is_some() { "None".to_string() } else {
            let te = crate::emit::body_sql_expr::lower_expr(ctx, &t_node, env)?;
            if matches!(te.ty, VarType::OptRecord(_) | VarType::OptScalar(_) | VarType::OptModelRow { .. }) { te.code } else { format!("Some({})", te.code) }
        };
        let e_code = if e_node.as_nil_node().is_some() { "None".to_string() } else {
            let ee = crate::emit::body_sql_expr::lower_expr(ctx, &e_node, env)?;
            if matches!(ee.ty, VarType::OptRecord(_) | VarType::OptScalar(_) | VarType::OptModelRow { .. }) { ee.code } else { format!("Some({})", ee.code) }
        };
        return Some(format!("if {} {{ {t_code} }} else {{ {e_code} }}", cond.code));
    }
    if node.as_nil_node().is_some() { return Some("None".to_string()); }
    let e = crate::emit::body_sql_expr::lower_expr(ctx, node, env)?;
    if matches!(e.ty, VarType::OptRecord(_) | VarType::OptScalar(_) | VarType::OptModelRow { .. }) { Some(e.code) } else { Some(format!("Some({})", e.code)) }
}

fn is_digits_only_regex(pat: &str) -> bool {
    let s = pat.strip_prefix('^').or_else(|| pat.strip_prefix("\\A")).unwrap_or(pat);
    let s = s.strip_suffix('$').or_else(|| s.strip_suffix("\\z")).unwrap_or(s);
    matches!(s, "\\d+" | "[0-9]+" | "\\d*" | "[0-9]*")
}

/// Resolve the effective scalar type for a path parameter (explicit `params` wins, else `:id`/`*_id` -> `:i64` unless wildcard or non-numeric constraint).
pub(crate) fn effective_path_param_type(ctx: &SqlLowerCtx<'_>, field: &str) -> ScalarType {
    if let Some(f) = ctx.pspec.and_then(|ps| ps.fields.iter().find(|f| f.source == ParamSource::Path && f.name == field)) {
        return f.ty;
    }
    if let Some(r) = ctx.route {
        let star = format!("*{field}");
        let brace_star = format!("{{*{field}}}");
        if r.path.split('/').any(|seg| seg == star || seg == brace_star) {
            return ScalarType::String;
        }
        let rkey = crate::ir_cp5c::Cp5cConfig::route_key(r.method, &r.path);
        if let Some(pat) = ctx.ir.cp5c.routing.route_constraints.get(&rkey).and_then(|c| c.segments.get(field)) {
            if !is_digits_only_regex(pat) {
                return ScalarType::String;
            }
        }
    }
    if field == "id" || field.ends_with("_id") {
        ScalarType::I64
    } else {
        ScalarType::String
    }
}

/// Assemble a complete Axum handler function for a lowered SQL/Web route body.
pub(crate) fn assemble_sql_handler(hname: &str, ctx: &mut SqlLowerCtx<'_>, body_code: &str) -> Option<String> {
    let mut cur_prelude = String::new();
    emit_current_prelude(&mut cur_prelude, ctx, body_code)?;
    let all_code = format!("{cur_prelude}{body_code}");
    let raw_form = needs_raw_body_form_parsing(ctx, &all_code);
    let has_pq = ctx.pspec.is_some_and(|ps| ps.fields.iter().any(|f| f.source == ParamSource::Query && all_code.contains(&format!("__pq_{}", f.name))));
    let uses_db = ctx.uses_db || all_code.contains("&db") || all_code.contains("db.");
    let uses_method = all_code.contains("method ==") || all_code.contains("method.") || all_code.contains("&method");
    let uses_format = all_code.contains("__req_format");
    let uses_uri = all_code.contains("uri.") || raw_form || has_pq || uses_format;
    let uses_headers = ctx.uses_headers || all_code.contains("headers.") || all_code.contains("&headers") || raw_form || uses_format || ctx.uses_session || ctx.uses_flash;
    let uses_bag = ctx.uses_bag || all_code.contains("__web_bag") || ctx.uses_flash || ctx.session_dirty;
    let uses_json = ctx.uses_json_params && !raw_form;
    let uses_form_extractor = ctx.uses_form_params && !raw_form;
    let uses_query_extractor = ctx.uses_query_params;
    let mut sig_args: Vec<String> = Vec::new();
    if uses_db {
        sig_args.push("axum::extract::State(db): axum::extract::State<std::sync::Arc<crate::db::DbHandle>>".to_string());
    }
    let mut path_prelude = String::new();
    if !ctx.path_params.is_empty() && !ctx.used_path_params.is_empty() {
        let path_types: Vec<String> = ctx.path_params.iter().map(|p| {
            if ctx.ir.format_extensions && ctx.path_params.last() == Some(p) {
                "String".to_string()
            } else {
                effective_path_param_type(ctx, p).as_rust().to_string()
            }
        }).collect();
        if ctx.path_params.len() == 1 {
            let p = &ctx.path_params[0];
            sig_args.push(format!("axum::extract::Path(path_{p}): axum::extract::Path<{}>", path_types[0]));
        } else {
            let names: Vec<String> = ctx.path_params.iter().map(|p| if ctx.used_path_params.contains(p) { format!("path_{p}") } else { format!("_path_{p}") }).collect();
            sig_args.push(format!("axum::extract::Path(({})): axum::extract::Path<({})>", names.join(", "), path_types.join(", ")));
        }
        if ctx.ir.format_extensions {
            if let Some(last_p) = ctx.path_params.last() {
                if ctx.used_path_params.contains(last_p) {
                    match effective_path_param_type(ctx, last_p) {
                        ScalarType::I64 => { let _ = writeln!(path_prelude, "    let path_{last_p}: i64 = match crate::web_runtime::strip_format_ext(&path_{last_p}).parse::<i64>() {{ Ok(v) => v, Err(_) => return axum::http::StatusCode::BAD_REQUEST.into_response() }};"); }
                        ScalarType::I32 => { let _ = writeln!(path_prelude, "    let path_{last_p}: i32 = match crate::web_runtime::strip_format_ext(&path_{last_p}).parse::<i32>() {{ Ok(v) => v, Err(_) => return axum::http::StatusCode::BAD_REQUEST.into_response() }};"); }
                        _ => { let _ = writeln!(path_prelude, "    let path_{last_p} = crate::web_runtime::strip_format_ext(&path_{last_p}).to_string();"); }
                    }
                }
            }
        }
    }
    if uses_query_extractor {
        let ps = ctx.pspec?;
        let ty = if ps.fields.iter().any(|f| f.source != ParamSource::Query) { crate::emit::body_sql_web::split_params_type(&ps.name, ParamSource::Query).unwrap_or_else(|| ps.name.clone()) } else { ps.name.clone() };
        sig_args.push(format!("axum::extract::Query(query_params): axum::extract::Query<{ty}>"));
    }
    if uses_method { sig_args.push("method: axum::http::Method".to_string()); }
    if uses_uri { sig_args.push("uri: axum::http::Uri".to_string()); }
    if uses_headers { sig_args.push("headers: axum::http::HeaderMap".to_string()); }
    if all_code.contains("csrf_ext") { sig_args.push("csrf_ext: Option<axum::Extension<crate::layers::CsrfToken>>".to_string()); }
    if let Some(ps) = ctx.pspec {
        for f in ps.fields.iter().filter(|f| f.source == ParamSource::Header) {
            if all_code.contains(&format!("header_{}", f.name)) {
                let w = f.wire_name.clone().unwrap_or_else(|| f.name.replace('_', "-"));
                let ty = if f.optional { format!("Option<{}>", f.ty.as_rust()) } else { f.ty.as_rust().to_string() };
                if f.optional {
                    let expr = match f.ty {
                        ScalarType::String => format!("headers.get({}).and_then(|v| v.to_str().ok()).map(str::to_string)", rust_str(&w)),
                        _ => format!("headers.get({}).and_then(|v| v.to_str().ok()).and_then(|s| s.parse::<{}>().ok())", rust_str(&w), f.ty.as_rust()),
                    };
                    let _ = writeln!(path_prelude, "    let header_{}: {ty} = {expr};", f.name);
                } else {
                    let expr = match f.ty {
                        ScalarType::String => format!("match headers.get({}).and_then(|v| v.to_str().ok()) {{ Some(s) => s.to_string(), None => return axum::http::StatusCode::BAD_REQUEST.into_response() }}", rust_str(&w)),
                        _ => format!("match headers.get({}).and_then(|v| v.to_str().ok()).and_then(|s| s.parse::<{}>().ok()) {{ Some(v) => v, None => return axum::http::StatusCode::BAD_REQUEST.into_response() }}", rust_str(&w), f.ty.as_rust()),
                    };
                    let _ = writeln!(path_prelude, "    let header_{}: {ty} = {expr};", f.name);
                    if f.ty == ScalarType::String {
                        if let Some(ml) = f.min_length { let _ = writeln!(path_prelude, "    if header_{}.chars().count() < {ml} {{ return axum::http::StatusCode::UNPROCESSABLE_ENTITY.into_response(); }}", f.name); }
                        if let Some(mx) = f.max_length { let _ = writeln!(path_prelude, "    if header_{}.chars().count() > {mx} {{ return axum::http::StatusCode::UNPROCESSABLE_ENTITY.into_response(); }}", f.name); }
                    }
                }
            }
        }
        if crate::emit::body_sql_web::params_has_checks(ps) {
            if uses_query_extractor { path_prelude.push_str("    if !query_params.check().is_empty() { return axum::http::StatusCode::UNPROCESSABLE_ENTITY.into_response(); }\n"); }
            if uses_form_extractor { path_prelude.push_str("    if !form_params.check().is_empty() { return axum::http::StatusCode::UNPROCESSABLE_ENTITY.into_response(); }\n"); }
            if uses_json { path_prelude.push_str("    if !json_params.check().is_empty() { return axum::http::StatusCode::UNPROCESSABLE_ENTITY.into_response(); }\n"); }
        }
    }
    if uses_json {
        let ps = ctx.pspec?;
        let ty = if ps.fields.iter().any(|f| f.source != ParamSource::Json) { crate::emit::body_sql_web::split_params_type(&ps.name, ParamSource::Json).unwrap_or_else(|| ps.name.clone()) } else { ps.name.clone() };
        sig_args.push(format!("axum::Json(json_params): axum::Json<{ty}>"));
    } else if uses_form_extractor {
        let ps = ctx.pspec?;
        let ty = if ps.fields.iter().any(|f| f.source != ParamSource::Form) { crate::emit::body_sql_web::split_params_type(&ps.name, ParamSource::Form).unwrap_or_else(|| ps.name.clone()) } else { ps.name.clone() };
        sig_args.push(format!("axum::Form(form_params): axum::Form<{ty}>"));
    } else if raw_form {
        sig_args.push("__raw_body: axum::body::Bytes".to_string());
    }
    let mut out = String::new();
    out.push_str("#[allow(unused_variables, unused_mut)]\n");
    let _ = writeln!(out, "pub async fn {hname}({}) -> axum::response::Response {{", sig_args.join(", "));
    out.push_str(&path_prelude);
    if uses_bag { out.push_str("    let mut __web_bag = crate::web_runtime::WebResponseBag::new();\n"); }
    if ctx.uses_session {
        let mk = if ctx.session_dirty { "mut " } else { "" };
        let _ = writeln!(out, "    let {mk}__session = crate::web_runtime::SessionStore::from_headers(&headers);");
    }
    if ctx.uses_flash { out.push_str("    let mut __flash = crate::web_runtime::FlashStore::from_headers(&headers);\n"); }
    if uses_format { out.push_str("    let __req_format = crate::web_runtime::detect_request_format(uri.path_and_query().map(|pq| pq.as_str()).unwrap_or(uri.path()), &headers);\n"); }
    if raw_form {
        let needs_form_multi = all_code.contains("__form_multi")
            || ctx.pspec.is_some_and(|ps| ps.fields.iter().any(|f| f.source == ParamSource::Form && f.list && all_code.contains(&format!("__pf_{}", f.name))));
        out.push_str("    let __mp_ct = headers.get(axum::http::header::CONTENT_TYPE).and_then(|v| v.to_str().ok()).unwrap_or(\"\").trim_start();\n");
        out.push_str("    let __multipart = if __mp_ct.len() >= 19 && __mp_ct.as_bytes()[..19].eq_ignore_ascii_case(b\"multipart/form-data\") { crate::web_runtime::parse_multipart(__mp_ct, __raw_body.clone(), crate::web_runtime::MAX_UPLOAD_BYTES).ok() } else { None };\n");
        if needs_form_multi {
            out.push_str("    let mut __form_multi = if let Some(ref m) = __multipart { let mut mm: std::collections::BTreeMap<String, Vec<String>> = std::collections::BTreeMap::new(); for (k, v) in &m.fields { mm.entry(k.clone()).or_default().push(v.clone()); } mm } else { crate::web_runtime::r2r_parse_form_multi(&__raw_body) };\n");
            if ctx.ir.cp5c.merge_query_params {
                out.push_str("    if let Some(q) = uri.query().filter(|q| !q.is_empty()) { for (qk, qvs) in crate::web_runtime::r2r_parse_query_multi(Some(q)) { __form_multi.entry(qk).or_insert(qvs); } }\n");
            }
            out.push_str("    let __form_fields: std::collections::BTreeMap<String, String> = __form_multi.iter().filter_map(|(k, v)| v.last().map(|s| (k.clone(), s.clone()))).collect();\n");
        } else {
            let mut_kw = if ctx.ir.cp5c.merge_query_params { "mut " } else { "" };
            let _ = writeln!(out, "    let {mut_kw}__form_fields: std::collections::BTreeMap<String, String> = if let Some(ref m) = __multipart {{ m.fields.clone() }} else {{ crate::web_runtime::parse_form_urlencoded(&__raw_body) }};");
            if ctx.ir.cp5c.merge_query_params {
                out.push_str("    if let Some(q) = uri.query().filter(|q| !q.is_empty()) { for (qk, qv) in crate::web_runtime::parse_form_urlencoded(q.as_bytes()) { __form_fields.entry(qk).or_insert(qv); } }\n");
            }
        }
        if let Some(ps) = ctx.pspec {
            for f in ps.fields.iter().filter(|f| f.source == ParamSource::Form) {
                emit_raw_form_field_binding(&mut out, f, &all_code);
            }
        }
    }
    if has_pq {
        if let Some(ps) = ctx.pspec {
            for f in ps.fields.iter().filter(|f| f.source == ParamSource::Query) {
                emit_raw_query_field_binding(&mut out, f, &all_code);
            }
        }
    }
    out.push_str(&cur_prelude);
    if uses_bag {
        out.push_str("    let __res: axum::response::Response = (async {\n");
        out.push_str(body_code);
        if !body_code.ends_with('\n') { out.push('\n'); }
        out.push_str("    }).await;\n");
        if ctx.session_dirty { out.push_str("    __session.commit(&mut __web_bag);\n"); }
        if ctx.uses_flash { out.push_str("    __flash.commit(&mut __web_bag);\n"); }
        out.push_str("    __web_bag.apply(__res)\n");
    } else {
        out.push_str(body_code);
        if !body_code.ends_with('\n') { out.push('\n'); }
    }
    out.push_str("}\n");
    Some(out)
}

pub(crate) use crate::emit::body_sql_rt::{emit_cp6b_web_runtime_helpers, try_lower_inlined_model_method, try_lower_rails_tx_expr};

struct WriteFinder<'a> { target: &'a str, found: bool }
impl<'pr> ruby_prism::Visit<'pr> for WriteFinder<'_> {
    fn visit_local_variable_write_node(&mut self, node: &ruby_prism::LocalVariableWriteNode<'pr>) {
        if node.name().as_slice() == self.target.as_bytes() { self.found = true; return; }
        ruby_prism::visit_local_variable_write_node(self, node);
    }
}
struct ReadFinder<'a> { target: &'a str, found: bool }
impl<'pr> ruby_prism::Visit<'pr> for ReadFinder<'_> {
    fn visit_local_variable_read_node(&mut self, node: &ruby_prism::LocalVariableReadNode<'pr>) {
        if node.name().as_slice() == self.target.as_bytes() { self.found = true; return; }
        ruby_prism::visit_local_variable_read_node(self, node);
    }
}
pub(crate) fn has_write_in(nodes: &[ruby_prism::Node<'_>], name: &str) -> bool {
    let mut f = WriteFinder { target: name, found: false };
    nodes.iter().any(|n| { ruby_prism::Visit::visit(&mut f, n); f.found })
}
fn has_nested_write_before_rebind(nodes: &[ruby_prism::Node<'_>], name: &str) -> bool {
    let mut f = WriteFinder { target: name, found: false };
    for n in nodes {
        if n.as_local_variable_write_node().is_some_and(|w| w.name().as_slice() == name.as_bytes()) { return false; }
        ruby_prism::Visit::visit(&mut f, n);
        if f.found { return true; }
        if n.as_if_node().is_some_and(|i| i.subsequent().is_none() && crate::emit::body_sql::nil_check(&i.predicate()).is_some_and(|(v, neg)| !neg && v == name) && i.statements().is_some_and(|s| s.body().iter().last().is_some_and(|st| st.as_return_node().is_some()))) { return false; }
    }
    false
}
pub(crate) fn needs_mut_after(rest: &[ruby_prism::Node<'_>], name: &str, indent: usize) -> bool { if indent > 4 { has_write_in(rest, name) || crate::emit::body_model_dirty::has_mutating_method_call(rest, name) } else { has_nested_write_before_rebind(rest, name) || crate::emit::body_model_dirty::has_mutating_method_call_before_rebind(rest, name) } }

pub(crate) fn has_read_in(nodes: &[ruby_prism::Node<'_>], name: &str) -> bool {
    let mut f = ReadFinder { target: name, found: false };
    nodes.iter().any(|n| { ruby_prism::Visit::visit(&mut f, n); f.found })
}
pub(crate) fn node_reads_var(node: &ruby_prism::Node<'_>, name: &str) -> bool {
    let mut finder = ReadFinder { target: name, found: false };
    ruby_prism::Visit::visit(&mut finder, node);
    finder.found
}
pub(crate) fn collect_all_reads(node: &ruby_prism::Node<'_>) -> BTreeSet<String> {
    struct AllReads(BTreeSet<String>);
    impl<'pr> ruby_prism::Visit<'pr> for AllReads {
        fn visit_local_variable_read_node(&mut self, node: &ruby_prism::LocalVariableReadNode<'pr>) {
            if let Ok(s) = std::str::from_utf8(node.name().as_slice()) { self.0.insert(s.to_string()); }
        }
    }
    let mut r = AllReads(BTreeSet::new());
    ruby_prism::Visit::visit(&mut r, node);
    r.0
}

fn lower_sql_segment(
    ctx: &mut SqlLowerCtx<'_>,
    seg_src: &str,
    env: &mut BTreeMap<String, VarType>,
    indent: usize,
    expect_response: bool,
) -> Option<String> {
    if seg_src.trim().is_empty() { return Some(String::new()); }
    let wrapped = format!("__r2r_route do\n{seg_src}\nend");
    let parsed = ruby_prism::parse(wrapped.as_bytes());
    if parsed.errors().next().is_some() { return None; }
    let call = parsed.node().as_program_node()?.statements().body().iter().next()?.as_call_node()?;
    let Some(body) = call.block()?.as_block_node()?.body() else { return Some(String::new()); };
    let stmts: Vec<ruby_prism::Node<'_>> = body.as_statements_node()?.body().iter().collect();
    if stmts.is_empty() { return Some(String::new()); }
    let mut deferred = BTreeMap::new();
    crate::emit::body_sql::lower_block(ctx, &stmts, env, &mut deferred, indent, expect_response)
}

/// Lower a `RouteFilterChain` (`before_action` -> `around_action` pre -> inner action -> `around_action` post LIFO -> `after_action` FIFO).
pub(crate) fn lower_sql_filter_chain(
    ctx: &mut SqlLowerCtx<'_>,
    chain: &crate::ir::RouteFilterChain,
    env: &mut BTreeMap<String, VarType>,
) -> Option<String> {
    ctx.uses_bag = true;
    let mut out = String::new();
    out.push_str(&lower_sql_segment(ctx, &chain.before_source, env, 8, false)?);
    for af in &chain.around_filters {
        out.push_str(&lower_sql_segment(ctx, &af.pre_source, env, 8, false)?);
    }
    let mut clone_pre = String::new();
    for (k, ty) in env.iter() {
        let non_copy = !matches!(ty, VarType::Scalar(ScalarType::I64 | ScalarType::I32 | ScalarType::F64 | ScalarType::Bool) | VarType::U64 | VarType::Unit | VarType::Nil | VarType::TrackedModelRow { .. });
        let shared = non_copy && chain.action_source.contains(k) && (chain.around_filters.iter().any(|af| af.post_source.contains(k)) || chain.after_sources.iter().any(|a| a.contains(k)));
        if shared {
            let ident = if let Some(bare) = k.strip_prefix('@') { format!("__ivar_{}", safe_local_ident(bare)) } else { safe_local_ident(k) };
            let _ = writeln!(clone_pre, "            let {ident} = {ident}.clone();");
        }
    }
    let mut action_env = env.clone();
    let action_code = if chain.action_source.trim().is_empty() {
        "            axum::http::StatusCode::NO_CONTENT.into_response()\n".to_string()
    } else {
        lower_sql_segment(ctx, &chain.action_source, &mut action_env, 12, true)?
    };
    let _ = writeln!(out, "        let __action_res: axum::response::Response = (async {{\n{clone_pre}{action_code}        }}).await;");
    for af in chain.around_filters.iter().rev() {
        out.push_str(&lower_sql_segment(ctx, &af.post_source, env, 8, false)?);
    }
    for after in &chain.after_sources {
        out.push_str(&lower_sql_segment(ctx, after, env, 8, false)?);
    }
    out.push_str("        __action_res\n");
    Some(out)
}
