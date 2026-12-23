//! Connection identity struct, handshake `connect` lowering, and WebSocket upgrade emitter.

use crate::emit::body::{parse_status_code, rust_str, safe_local_ident, split_call_args};
use crate::ir::AxumIr;
use crate::ir_cable::CableConnectSpec;
use r2r_core::body::unwrap_parens;
use r2r_core::prism_util;
use r2r_core::types::ScalarType;
use r2r_sql::QueryReturn;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

#[derive(Debug, Clone, PartialEq, Eq)]
enum CValTy { Str, OptStr, Int, OptInt, Bool, OptBool, Nil, Record(String), OptRecord(String) }

struct ConnectCtx<'a> { ir: &'a AxumIr, vars: BTreeMap<String, CValTy>, outer_vars: BTreeSet<String>, returns_option: bool }

/// Emit `CableIdentity` struct into generated `src/cable.rs`.
pub(crate) fn emit_identity_struct(out: &mut String, identified_by: &[String]) {
    out.push_str("#[derive(Debug, Clone, Default)]\npub struct CableIdentity {\n");
    for ident in identified_by {
        let _ = writeln!(out, "    pub {}: String,", safe_local_ident(ident));
    }
    out.push_str("}\n\n");
}

/// Emit self-contained query and cookie lookup helpers into generated `src/cable.rs`.
pub(crate) fn emit_connect_helpers(out: &mut String) {
    out.push_str(
        r##"fn cable_hex_nibble(b: u8) -> Option<u8> {
    match b { b'0'..=b'9' => Some(b - b'0'), b'a'..=b'f' => Some(b - b'a' + 10), b'A'..=b'F' => Some(b - b'A' + 10), _ => None }
}
fn cable_percent_decode(input: &[u8]) -> String {
    let mut out = Vec::with_capacity(input.len());
    let mut i = 0;
    while i < input.len() {
        match input[i] {
            b'+' => { out.push(b' '); i += 1; }
            b'%' if i + 2 < input.len() => {
                if let (Some(hi), Some(lo)) = (cable_hex_nibble(input[i + 1]), cable_hex_nibble(input[i + 2])) { out.push((hi << 4) | lo); i += 3; }
                else { out.push(b'%'); i += 1; }
            }
            b => { out.push(b); i += 1; }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}
fn cable_query_param(query: Option<&str>, key: &str) -> Option<String> {
    for pair in query?.split('&').filter(|p| !p.is_empty()) {
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        if k == key || cable_percent_decode(k.as_bytes()) == key { return Some(cable_percent_decode(v.as_bytes())); }
    }
    None
}
fn cable_raw_cookie(headers: &axum::http::HeaderMap, name: &str) -> Option<String> {
    for hdr in headers.get_all(axum::http::header::COOKIE) {
        let Ok(s) = hdr.to_str() else { continue; };
        for pair in s.split(';') {
            if let Some((k, v)) = pair.trim().split_once('=') {
                if k.trim() == name { return Some(v.trim().to_string()); }
            }
        }
    }
    None
}

"##,
    );
}

fn try_emit_current_auth(out: &mut String, ir: &AxumIr, sym: &str) -> bool {
    let Some(cur) = (ir.sql.database.is_some()).then(|| ir.cp5c.currents.iter().find(|c| c.name == sym)).flatten() else { return false; };
    let Some(rec) = cur.returns.as_deref().map(|r| r.trim_end_matches('?')) else { return false; };
    let ok_rec = ir.sql.records.iter().find(|r| r.name == rec).is_some_and(|r| r.fields.iter().any(|f| f.name == "id" && f.ty == ScalarType::I64) && r.fields.iter().any(|f| f.name == "name" && f.ty == ScalarType::String));
    let trimmed = cur.body_source.trim();
    if !ok_rec || trimmed.is_empty() { return false; }
    let is_blk = trimmed.starts_with("do") || trimmed.starts_with('{');
    let src = if is_blk { format!("__r2r_cur {trimmed}") } else { trimmed.to_string() };
    let parsed = ruby_prism::parse(src.as_bytes());
    if parsed.errors().next().is_some() { return false; }
    let stmts: Vec<_> = if is_blk {
        parsed.node().as_program_node().and_then(|p| p.statements().body().iter().next()).and_then(|s| s.as_call_node()).and_then(|c| c.block()).and_then(|b| b.as_block_node()).and_then(|b| b.body()).and_then(|b| b.as_statements_node()).map(|s| s.body().iter().collect()).unwrap_or_default()
    } else { parsed.node().as_program_node().map(|p| p.statements().body().iter().collect()).unwrap_or_default() };
    let Some((last, head)) = stmts.split_last() else { return false; };
    let mut ctx = ConnectCtx { ir, vars: BTreeMap::new(), outer_vars: BTreeSet::new(), returns_option: true };
    let mut body = String::new();
    for s in head { let Some(c) = lower_stmt(&mut ctx, s, 4) else { return false; }; body.push_str(&c); if !c.ends_with('\n') { body.push('\n'); } }
    let Some((tail, ty)) = lower_val(&mut ctx, last) else { return false; };
    let bind = match &ty { CValTy::OptRecord(r) if r == rec => format!("    let u = ({tail})?;\n"), CValTy::Record(r) if r == rec => format!("    let u = {tail};\n"), _ => return false };
    let _ = write!(out, "#[allow(unused_mut, unused_parens, unused_variables)]\nasync fn cable_authenticate(headers: &axum::http::HeaderMap, db: &CableDb) -> Option<CableUser> {{\n{body}{bind}    Some(CableUser {{ id: u.id, key: u.id.to_string(), name: u.name }})\n}}\n\n");
    true
}
/// Emit legacy `cable_authenticate` when `connect do ... end` is absent.
pub(crate) fn emit_auth_fn(out: &mut String, ir: &AxumIr, auth_sym: Option<&str>) {
    let Some(sym) = auth_sym else { out.push_str("async fn cable_authenticate(_headers: &axum::http::HeaderMap, _db: &CableDb) -> Option<CableUser> {\n    Some(CableUser { id: 0, key: \"anonymous\".to_string(), name: \"anonymous\".to_string() })\n}\n\n"); return; };
    if try_emit_current_auth(out, ir, sym) { return; }
    let has_session_lookup = ir.sql.database.is_some() && ir.sql.queries.iter().any(|q| q.name == "user_for_session" && q.args.len() == 1 && q.args[0].name == "token" && q.args[0].ty == ScalarType::String && matches!(&q.returns, QueryReturn::OptionalRecord(rn) if ir.sql.records.iter().find(|r| r.name == *rn).is_some_and(|r| r.fields.iter().any(|f| f.name == "id" && f.ty == ScalarType::I64) && r.fields.iter().any(|f| f.name == "name" && f.ty == ScalarType::String))));
    if has_session_lookup {
        out.push_str("async fn cable_authenticate(headers: &axum::http::HeaderMap, db: &CableDb) -> Option<CableUser> {\n    let tok = crate::web_runtime::read_cookie(headers, \"session_token\", true)?;\n    let u = crate::db::user_for_session(db, &crate::db::UserForSessionParams { token: tok }).await.ok()??;\n    Some(CableUser { id: u.id, key: u.id.to_string(), name: u.name })\n}\n\n");
        return;
    }
    out.push_str("async fn cable_authenticate(headers: &axum::http::HeaderMap, _db: &CableDb) -> Option<CableUser> {\n");
    if ir.needs_web_crypto() {
        out.push_str("    let raw = crate::web_runtime::read_cookie(headers, \"session_token\", true)");
        if sym != "session_token" {
            let _ = write!(out, "\n        .or_else(|| crate::web_runtime::read_cookie(headers, {}, true))", rust_str(sym));
        }
        if ir.session.is_some() {
            let sym_id = format!("{sym}_id");
            let _ = write!(
                out,
                "\n        .or_else(|| {{ let s = crate::web_runtime::SessionStore::from_headers(headers); s.get(\"user_id\").or_else(|| s.get({})).or_else(|| s.get({})).map(str::to_string) }})",
                rust_str(&sym_id),
                rust_str(sym),
            );
        }
        if ir.has_auth() {
            out.push_str("\n        .or_else(|| crate::auth::authorize_http_request(headers, \"cable\", 0, \"\", &[], None).ok().map(|c| c.sub))");
        }
        out.push_str(";\n    raw.map(|v| parse_cable_user(&v))\n");
    } else if ir.has_auth() {
        out.push_str("    crate::auth::authorize_http_request(headers, \"cable\", 0, \"\", &[], None).ok().map(|c| parse_cable_user(&c.sub))\n");
    } else {
        out.push_str("    headers.get(\"x-cable-user\").and_then(|v| v.to_str().ok()).map(str::trim).filter(|s| !s.is_empty()).map(parse_cable_user)\n");
    }
    out.push_str("}\n\n");
}

/// Emit `cable_upgrade` WebSocket handshake handler.
pub(crate) fn emit_upgrade_fn(out: &mut String, has_db: bool, has_connect: bool) {
    out.push_str("/// Axum WebSocket upgrade handler for the Sokuryu Cable endpoint.\n");
    if has_connect {
        if has_db {
            out.push_str("pub async fn cable_upgrade(axum::extract::State(db): axum::extract::State<std::sync::Arc<crate::db::DbHandle>>, ws: axum::extract::ws::WebSocketUpgrade, headers: axum::http::HeaderMap, uri: axum::http::Uri) -> axum::response::Response {\n");
        } else {
            out.push_str("pub async fn cable_upgrade(ws: axum::extract::ws::WebSocketUpgrade, headers: axum::http::HeaderMap, uri: axum::http::Uri) -> axum::response::Response {\n    let db: CableDb = ();\n");
        }
        out.push_str("    let (auth_user, identity) = match cable_connect(&headers, uri.query(), &db).await {\n        Ok(ok) => ok,\n        Err(status) => return axum::response::IntoResponse::into_response((status, \"\")),\n    };\n");
        out.push_str("    ws.read_buffer_size(8 * 1024).protocols([\"actioncable-v1-json\"]).on_upgrade(move |socket| async move {\n        run_cable_session(socket, auth_user, identity, db).await\n    })\n}\n\n");
        return;
    }
    if has_db {
        out.push_str("pub async fn cable_upgrade(axum::extract::State(db): axum::extract::State<std::sync::Arc<crate::db::DbHandle>>, ws: axum::extract::ws::WebSocketUpgrade, headers: axum::http::HeaderMap) -> axum::response::Response {\n");
    } else {
        out.push_str("pub async fn cable_upgrade(ws: axum::extract::ws::WebSocketUpgrade, headers: axum::http::HeaderMap) -> axum::response::Response {\n    let db: CableDb = ();\n");
    }
    out.push_str("    let auth_user = cable_authenticate(&headers, &db).await;\n");
    out.push_str("    ws.read_buffer_size(8 * 1024).protocols([\"actioncable-v1-json\"]).on_upgrade(move |socket| async move {\n        match auth_user {\n            Some(user) => run_cable_session(socket, user, CableIdentity::default(), db).await,\n            None => send_unauthorized_and_close(socket).await,\n        }\n    })\n}\n\n");
}

/// Emit `cable_connect` handshake authenticator lowered from `connect do ... end`.
pub(crate) fn emit_connect_fn(out: &mut String, ir: &AxumIr, connect: &CableConnectSpec) {
    out.push_str("#[allow(unused_mut, unused_parens)]\nasync fn cable_connect(headers: &axum::http::HeaderMap, query: Option<&str>, db: &CableDb) -> Result<(CableUser, CableIdentity), axum::http::StatusCode> {\n");
    out.push_str("    let mut __user = CableUser { id: 0, key: \"anonymous\".to_string(), name: \"anonymous\".to_string() };\n");
    out.push_str("    let mut __identity = CableIdentity::default();\n");
    let parsed = ruby_prism::parse(connect.body_source.as_bytes());
    if parsed.errors().next().is_none() {
        if let Some(stmts) = parsed.node().as_program_node().map(|p| p.statements()) {
            let mut ctx = ConnectCtx { ir, vars: BTreeMap::new(), outer_vars: BTreeSet::new(), returns_option: false };
            for stmt in stmts.body().iter() {
                if let Some(code) = lower_stmt(&mut ctx, &stmt, 4) {
                    out.push_str(&code);
                    if !code.ends_with('\n') { out.push('\n'); }
                }
            }
        }
    }
    out.push_str("    Ok((__user, __identity))\n}\n\n");
}

fn lower_block_stmts(ctx: &mut ConnectCtx<'_>, stmts: Option<ruby_prism::StatementsNode<'_>>, indent: usize) -> String {
    let Some(st) = stmts else { return String::new(); };
    let (saved_vars, saved_outer) = (ctx.vars.clone(), ctx.outer_vars.clone());
    ctx.outer_vars.extend(ctx.vars.keys().cloned());
    let mut out = String::new();
    for s in st.body().iter() {
        if let Some(c) = lower_stmt(ctx, &s, indent) {
            out.push_str(&c);
            if !c.ends_with('\n') { out.push('\n'); }
        }
    }
    ctx.vars = saved_vars;
    ctx.outer_vars = saved_outer;
    out
}

fn lower_if_node(ctx: &mut ConnectCtx<'_>, if_n: &ruby_prism::IfNode<'_>, indent: usize) -> Option<String> {
    let pad = " ".repeat(indent);
    let cond = lower_cond(ctx, &if_n.predicate())?;
    let body = lower_block_stmts(ctx, if_n.statements(), indent + 4);
    let mut out = format!("{pad}if {cond} {{\n{body}{pad}}}");
    if let Some(sub) = if_n.subsequent() {
        if let Some(else_n) = sub.as_else_node() {
            let eb = lower_block_stmts(ctx, else_n.statements(), indent + 4);
            let _ = write!(out, " else {{\n{eb}{pad}}}");
        } else if let Some(elsif_n) = sub.as_if_node() {
            let sub_if = lower_if_node(ctx, &elsif_n, indent)?;
            let _ = write!(out, " else {}", sub_if.trim_start());
        }
    }
    Some(out)
}

fn lower_stmt(ctx: &mut ConnectCtx<'_>, node: &ruby_prism::Node<'_>, indent: usize) -> Option<String> {
    let pad = " ".repeat(indent);
    if let Some(lvar) = node.as_local_variable_write_node() {
        let name = std::str::from_utf8(lvar.name().as_slice()).ok()?.to_string();
        let (expr, ty) = lower_val(ctx, &lvar.value())?;
        let ident = safe_local_ident(&name);
        if ctx.outer_vars.contains(&name) && ctx.vars.get(&name) == Some(&ty) {
            return Some(format!("{pad}{ident} = {expr};"));
        }
        ctx.vars.insert(name, ty);
        return Some(format!("{pad}let mut {ident} = {expr};"));
    }
    if let Some(if_n) = node.as_if_node() { return lower_if_node(ctx, &if_n, indent); }
    if let Some(un_n) = node.as_unless_node() {
        let cond = lower_cond(ctx, &un_n.predicate())?;
        let body = lower_block_stmts(ctx, un_n.statements(), indent + 4);
        let mut out = format!("{pad}if !({cond}) {{\n{body}{pad}}}");
        if let Some(else_n) = un_n.else_clause() {
            let eb = lower_block_stmts(ctx, else_n.statements(), indent + 4);
            let _ = write!(out, " else {{\n{eb}{pad}}}");
        }
        return Some(out);
    }
    if let Some(ret) = node.as_return_node() {
        if ctx.returns_option { return ret.arguments().is_none_or(|a| a.arguments().len() == 1 && a.arguments().iter().next().is_some_and(|n| n.as_nil_node().is_some())).then(|| format!("{pad}return None;")); }
        return ret.arguments().is_none().then(|| format!("{pad}return Ok((__user, __identity));"));
    }
    let call = node.as_call_node()?;
    let cname = std::str::from_utf8(call.name().as_slice()).ok()?;
    let (pos, kw) = split_call_args(&call)?;
    if call.receiver().is_some_and(|r| r.as_self_node().is_some()) {
        if let Some(attr) = cname.strip_suffix('=') {
            if pos.len() == 1 && kw.is_empty() {
                let s_expr = lower_as_string(ctx, &pos[0])?;
                let field = safe_local_ident(attr);
                let mut out = format!("{pad}__identity.{field} = {s_expr};");
                if attr == "current_user" || attr == "user" {
                    let _ = write!(out, "\n{pad}__user = parse_cable_user(&__identity.{field});");
                }
                return Some(out);
            }
        }
    }
    if call.receiver().is_none() && cname == "reject_unauthorized_connection" {
        if let Some(sn) = kw.get("status").or_else(|| pos.first()) {
            let code = parse_status_code(sn)?;
            return Some(format!("{pad}return Err(axum::http::StatusCode::from_u16({code}).unwrap_or(axum::http::StatusCode::UNAUTHORIZED));"));
        }
        return Some(format!("{pad}return Err(axum::http::StatusCode::UNAUTHORIZED);"));
    }
    try_lower_sql_call(ctx, &call).map(|(expr, _)| format!("{pad}let _ = {expr};"))
}

fn bare_call_name<'a>(node: &'a ruby_prism::Node<'a>) -> Option<&'a str> {
    let c = node.as_call_node()?;
    (c.receiver().is_none() && c.arguments().is_none()).then(|| std::str::from_utf8(c.name().as_slice()).ok()).flatten()
}

fn to_pascal(s: &str) -> String {
    s.split('_').filter(|p| !p.is_empty()).map(|p| {
        let mut c = p.chars();
        c.next().map_or_else(String::new, |f| f.to_ascii_uppercase().to_string() + c.as_str())
    }).collect()
}

fn coerce_sql_arg(expr: &str, ty: &CValTy, target: ScalarType) -> String {
    match target {
        ScalarType::String => match ty {
            CValTy::OptStr => format!("({expr}).unwrap_or_default()"),
            CValTy::Str => expr.to_string(),
            CValTy::OptInt | CValTy::OptBool => format!("({expr}).map(|v| v.to_string()).unwrap_or_default()"),
            CValTy::Nil => "String::new()".to_string(),
            _ => format!("({expr}).to_string()"),
        },
        ScalarType::I64 => match ty {
            CValTy::Int => expr.to_string(),
            CValTy::OptInt => format!("({expr}).unwrap_or(0_i64)"),
            CValTy::Str => format!("({expr}).parse::<i64>().unwrap_or(0_i64)"),
            CValTy::OptStr => format!("({expr}).as_deref().and_then(|s| s.parse::<i64>().ok()).unwrap_or(0_i64)"),
            CValTy::Bool => format!("i64::from({expr})"),
            _ => "0_i64".to_string(),
        },
        ScalarType::I32 => match ty {
            CValTy::Int => format!("({expr}) as i32"),
            CValTy::OptInt => format!("({expr}).unwrap_or(0) as i32"),
            CValTy::Str => format!("({expr}).parse::<i32>().unwrap_or(0_i32)"),
            CValTy::OptStr => format!("({expr}).as_deref().and_then(|s| s.parse::<i32>().ok()).unwrap_or(0_i32)"),
            _ => "0_i32".to_string(),
        },
        ScalarType::Bool => match ty {
            CValTy::Bool => expr.to_string(),
            CValTy::OptBool => format!("({expr}).unwrap_or(false)"),
            _ => "false".to_string(),
        },
        ScalarType::F64 => match ty {
            CValTy::Int => format!("({expr}) as f64"),
            CValTy::Str => format!("({expr}).parse::<f64>().unwrap_or(0.0_f64)"),
            _ => "0.0_f64".to_string(),
        },
    }
}

fn cval_from_scalar(ty: ScalarType, optional: bool) -> CValTy {
    match (ty, optional) {
        (ScalarType::String | ScalarType::F64, false) => CValTy::Str,
        (ScalarType::String | ScalarType::F64, true) => CValTy::OptStr,
        (ScalarType::I64 | ScalarType::I32, false) => CValTy::Int,
        (ScalarType::I64 | ScalarType::I32, true) => CValTy::OptInt,
        (ScalarType::Bool, false) => CValTy::Bool,
        (ScalarType::Bool, true) => CValTy::OptBool,
    }
}

fn try_lower_sql_call(ctx: &mut ConnectCtx<'_>, call: &ruby_prism::CallNode<'_>) -> Option<(String, CValTy)> {
    if ctx.ir.sql.database.is_none() { return None; }
    if call.receiver().is_some() && call.receiver().as_ref().and_then(bare_call_name) != Some("db") { return None; }
    let qname = std::str::from_utf8(call.name().as_slice()).ok()?;
    let (pos, kw) = split_call_args(call)?;
    let (expected_args, ret_ty, is_exec) = if let Some(q) = ctx.ir.sql.queries.iter().find(|q| q.name == qname) {
        let ty = match &q.returns {
            QueryReturn::Scalar(s) => cval_from_scalar(*s, false),
            QueryReturn::OptionalScalar(s) => cval_from_scalar(*s, true),
            QueryReturn::Record(r) => CValTy::Record(r.clone()),
            QueryReturn::OptionalRecord(r) => CValTy::OptRecord(r.clone()),
            QueryReturn::ListRecord(_) => return None,
        };
        (&q.args, ty, false)
    } else if let Some(ex) = ctx.ir.sql.executes.iter().find(|e| e.name == qname) {
        (&ex.args, CValTy::Int, true)
    } else {
        return None;
    };
    let params_arg = if expected_args.is_empty() {
        if !pos.is_empty() || !kw.is_empty() { return None; }
        String::new()
    } else if expected_args.len() == 1 && pos.len() == 1 && kw.is_empty() {
        let arg = &expected_args[0];
        let (ve, vt) = lower_val(ctx, &pos[0])?;
        format!(", &crate::db::{}Params {{ {}: {} }}", to_pascal(qname), arg.name, coerce_sql_arg(&ve, &vt, arg.ty))
    } else {
        if !pos.is_empty() || kw.len() != expected_args.len() { return None; }
        let mut fields = Vec::new();
        for arg in expected_args {
            let (ve, vt) = lower_val(ctx, kw.get(&arg.name)?)?;
            fields.push(format!("{}: {}", arg.name, coerce_sql_arg(&ve, &vt, arg.ty)));
        }
        format!(", &crate::db::{}Params {{ {} }}", to_pascal(qname), fields.join(", "))
    };
    let cast = if is_exec { " as i64" } else { "" };
    let try_op = if ctx.returns_option { ".ok()?" } else { ".map_err(|_| axum::http::StatusCode::INTERNAL_SERVER_ERROR)?" };
    Some((format!("crate::db::{qname}(db{params_arg}).await{try_op}{cast}"), ret_ty))
}
fn try_lower_helper_call(ctx: &mut ConnectCtx<'_>, call: &ruby_prism::CallNode<'_>) -> Option<(String, CValTy)> {
    if call.receiver().is_some() || call.block().is_some() { return None; }
    let cname = std::str::from_utf8(call.name().as_slice()).ok()?;
    let h = ctx.ir.cp5c.helpers.iter().find(|h| h.name == cname && h.return_secret.is_none() && h.params.iter().all(|p| p.secret.is_none()))?;
    let (pos, kw) = split_call_args(call)?;
    if !kw.is_empty() || pos.len() != h.params.len() { return None; }
    let mut args = Vec::with_capacity(pos.len());
    for (node, p) in pos.iter().zip(&h.params) {
        let (ae, at) = lower_val(ctx, node)?;
        args.push(match (p.ty, p.optional, at) {
            (ScalarType::String, false, CValTy::Str) => format!("({ae}).as_str()"),
            (ScalarType::String, false, CValTy::OptStr) => format!("({ae}).as_deref().unwrap_or(\"\")"),
            (ScalarType::String, false, CValTy::Nil) => "\"\"".into(),
            (ScalarType::String, false, ref o) => format!("&({})", coerce_sql_arg(&ae, o, ScalarType::String)),
            (ScalarType::String, true, CValTy::Nil) => "None".into(), (ScalarType::String, true, CValTy::OptStr) => format!("({ae}).as_deref()"),
            (ScalarType::String, true, CValTy::Str) => format!("Some(({ae}).as_str())"), (ScalarType::String, true, _) => return None,
            (sc, false, ref o) => coerce_sql_arg(&ae, o, sc), (_, true, CValTy::Nil) => "None".into(),
            (ScalarType::I64, true, CValTy::OptInt) | (ScalarType::Bool, true, CValTy::OptBool) => ae,
            (ScalarType::I32, true, CValTy::OptInt) => format!("({ae}).map(|v| v as i32)"),
            (sc, true, ref o) => format!("Some({})", coerce_sql_arg(&ae, o, sc)),
        });
    }
    Some((format!("crate::helpers::{}({})", r2r_core::types::helper_rust_ident(&h.name), args.join(", ")), cval_from_scalar(h.return_ty, h.return_optional)))
}
fn lower_if_val(ctx: &mut ConnectCtx<'_>, if_n: &ruby_prism::IfNode<'_>) -> Option<(String, CValTy)> {
    let cond = lower_cond(ctx, &if_n.predicate())?;
    let (te, tt) = lower_val(ctx, &if_n.statements()?.body().iter().last()?)?;
    let sub = if_n.subsequent()?;
    let (ee, et) = if let Some(en) = sub.as_else_node() { lower_val(ctx, &en.statements()?.body().iter().last()?)? } else { lower_if_val(ctx, &sub.as_if_node()?)? };
    let wrap = |e: String, t: CValTy| match t {
        CValTy::Str => Some((format!("Some({e})"), CValTy::OptStr)), CValTy::Int => Some((format!("Some({e})"), CValTy::OptInt)),
        CValTy::Bool => Some((format!("Some({e})"), CValTy::OptBool)), CValTy::Record(r) => Some((format!("Some({e})"), CValTy::OptRecord(r))),
        CValTy::OptStr | CValTy::OptInt | CValTy::OptBool | CValTy::OptRecord(_) => Some((e, t)), _ => None,
    };
    let (t2, e2, ty) = match (tt, et) {
        (CValTy::Nil, o) => { let (e, t) = wrap(ee, o)?; ("None".into(), e, t) } (o, CValTy::Nil) => { let (e, t) = wrap(te, o)?; (e, "None".into(), t) }
        (CValTy::OptStr, CValTy::Str) => (te, format!("Some({ee})"), CValTy::OptStr), (CValTy::Str, CValTy::OptStr) => (format!("Some({te})"), ee, CValTy::OptStr),
        (a, b) if a == b => (te, ee, a), _ => return None,
    };
    Some((format!("if {cond} {{ {t2} }} else {{ {e2} }}"), ty))
}

fn lower_as_string(ctx: &mut ConnectCtx<'_>, node: &ruby_prism::Node<'_>) -> Option<String> {
    let (expr, ty) = lower_val(ctx, node)?;
    Some(match ty {
        CValTy::Str => expr,
        CValTy::OptStr => format!("({expr}).unwrap_or_default()"),
        CValTy::Int | CValTy::Bool => format!("({expr}).to_string()"),
        CValTy::OptInt | CValTy::OptBool => format!("({expr}).map(|v| v.to_string()).unwrap_or_default()"),
        CValTy::Nil => "String::new()".to_string(),
        CValTy::Record(_) | CValTy::OptRecord(_) => return None,
    })
}

fn lower_cond(ctx: &mut ConnectCtx<'_>, node: &ruby_prism::Node<'_>) -> Option<String> {
    let (expr, ty) = lower_val(ctx, node)?;
    Some(cond_from_val(expr, ty))
}

fn cond_from_val(expr: String, ty: CValTy) -> String {
    match ty {
        CValTy::Bool => expr,
        CValTy::OptBool => format!("({expr}).unwrap_or(false)"),
        CValTy::Int => format!("({expr}) != 0"),
        CValTy::Str => format!("!({expr}).is_empty()"),
        CValTy::OptInt | CValTy::OptStr | CValTy::OptRecord(_) => format!("({expr}).is_some()"),
        CValTy::Nil => "false".to_string(),
        CValTy::Record(_) => format!("{{ let _ = &({expr}); true }}"),
    }
}

fn lower_eq_cmp(ctx: &mut ConnectCtx<'_>, lhs_n: &ruby_prism::Node<'_>, rhs_n: &ruby_prism::Node<'_>, neq: bool) -> Option<(String, CValTy)> {
    let ((le, lt), (re, rt)) = (lower_val(ctx, lhs_n)?, lower_val(ctx, rhs_n)?);
    let op = if neq { "!=" } else { "==" };
    let expr = match (&lt, &rt) {
        (CValTy::Nil, CValTy::Nil) => (!neq).to_string(),
        (CValTy::OptStr | CValTy::OptInt | CValTy::OptBool | CValTy::OptRecord(_), CValTy::Nil) => {
            if neq { format!("({le}).is_some()") } else { format!("({le}).is_none()") }
        }
        (CValTy::Nil, CValTy::OptStr | CValTy::OptInt | CValTy::OptBool | CValTy::OptRecord(_)) => {
            if neq { format!("({re}).is_some()") } else { format!("({re}).is_none()") }
        }
        (_, CValTy::Nil) => format!("{{ let _ = &({le}); {neq} }}"),
        (CValTy::Nil, _) => format!("{{ let _ = &({re}); {neq} }}"),
        (CValTy::OptStr, CValTy::Str) => format!("({le}).as_deref() {op} Some(({re}).as_str())"),
        (CValTy::Str, CValTy::OptStr) => format!("Some(({le}).as_str()) {op} ({re}).as_deref()"),
        (CValTy::OptInt, CValTy::Int) | (CValTy::OptBool, CValTy::Bool) => format!("({le}) {op} Some({re})"),
        (CValTy::Int, CValTy::OptInt) | (CValTy::Bool, CValTy::OptBool) => format!("Some({le}) {op} ({re})"),
        (a, b) if a == b => format!("({le}) {op} ({re})"),
        _ => return None,
    };
    Some((expr, CValTy::Bool))
}

fn lower_cookie_helper(ir: &AxumIr, name: &str, mode: &str) -> String {
    match mode {
        "signed" if ir.needs_web_crypto() => format!("crate::web_runtime::read_cookie(headers, {}, true)", rust_str(name)),
        "encrypted" if ir.needs_web_crypto() => format!("crate::web_runtime::read_encrypted_cookie(headers, {})", rust_str(name)),
        "signed" | "encrypted" => "None::<String>".to_string(),
        _ => format!("cable_raw_cookie(headers, {})", rust_str(name)),
    }
}

fn lower_val(ctx: &mut ConnectCtx<'_>, node: &ruby_prism::Node<'_>) -> Option<(String, CValTy)> {
    let unwrapped = unwrap_parens(node);
    let node = unwrapped.as_ref().unwrap_or(node);
    if let Some(s) = prism_util::as_string(node).or_else(|| prism_util::as_symbol(node)) {
        return Some((format!("{}.to_string()", rust_str(&s)), CValTy::Str));
    }
    if let Some(i) = prism_util::as_i64(node) { return Some((format!("{i}_i64"), CValTy::Int)); }
    if let Some(b) = prism_util::as_bool(node) { return Some((b.to_string(), CValTy::Bool)); }
    if node.as_nil_node().is_some() { return Some(("None::<String>".to_string(), CValTy::Nil)); }
    if let Some(interp) = node.as_interpolated_string_node() {
        let (mut fmt, mut args) = (String::new(), Vec::new());
        for part in interp.parts().iter() {
            if let Some(sn) = part.as_string_node() {
                fmt.push_str(&std::str::from_utf8(sn.unescaped()).ok()?.replace('{', "{{").replace('}', "}}"));
            } else if let Some(emb) = part.as_embedded_statements_node() {
                fmt.push_str("{}");
                args.push(lower_as_string(ctx, &emb.statements()?.body().iter().next()?)?);
            } else { return None; }
        }
        return Some((format!("format!({}, {})", rust_str(&fmt), args.join(", ")), CValTy::Str));
    }
    if let Some(lv) = node.as_local_variable_read_node() {
        let name = std::str::from_utf8(lv.name().as_slice()).ok()?;
        let ty = ctx.vars.get(name)?.clone();
        let ident = safe_local_ident(name);
        let code = match ty {
            CValTy::Int | CValTy::OptInt | CValTy::Bool | CValTy::OptBool => ident,
            CValTy::Nil => "None::<String>".to_string(),
            _ => format!("{ident}.clone()"),
        };
        return Some((code, ty));
    }
    if let Some(and_n) = node.as_and_node() {
        return Some((format!("(({}) && ({}))", lower_cond(ctx, &and_n.left())?, lower_cond(ctx, &and_n.right())?), CValTy::Bool));
    }
    if let Some(or_n) = node.as_or_node() {
        let ((le, lt), (re, rt)) = (lower_val(ctx, &or_n.left())?, lower_val(ctx, &or_n.right())?);
        return Some(match (&lt, &rt) {
            (CValTy::OptStr, CValTy::Str) => (format!("({le}).unwrap_or_else(|| {re})"), CValTy::Str),
            (CValTy::OptStr, CValTy::OptStr) => (format!("({le}).or_else(|| {re})"), CValTy::OptStr),
            (CValTy::OptInt, CValTy::Int) | (CValTy::OptBool, CValTy::Bool) => (format!("({le}).unwrap_or({re})"), rt),
            (CValTy::OptInt, CValTy::OptInt) => (format!("({le}).or({re})"), CValTy::OptInt),
            _ => (format!("(({}) || ({}))", cond_from_val(le, lt), cond_from_val(re, rt)), CValTy::Bool),
        });
    }
    if let Some(if_n) = node.as_if_node() { return lower_if_val(ctx, &if_n); }
    let call = node.as_call_node()?;
    let cname = std::str::from_utf8(call.name().as_slice()).ok()?;
    let (pos, kw) = split_call_args(&call)?;
    if let Some(recv) = call.receiver() {
        if recv.as_constant_read_node().is_some_and(|c| c.name().as_slice() == b"Crypto") && kw.is_empty() {
            if cname == "sha256_hex" && pos.len() == 1 { return Some((format!("crate::secret_rt::sha256_hex(({}).as_bytes())", lower_as_string(ctx, &pos[0])?), CValTy::Str)); }
            if cname == "ct_eq" && pos.len() == 2 { return Some((format!("crate::secret_rt::ct_eq(({}).as_bytes(), ({}).as_bytes())", lower_as_string(ctx, &pos[0])?, lower_as_string(ctx, &pos[1])?), CValTy::Bool)); }
        }
        if recv.as_self_node().is_some() && pos.is_empty() && kw.is_empty() { return Some((format!("__identity.{}.clone()", safe_local_ident(cname)), CValTy::Str)); }
        if cname == "!" && pos.is_empty() && kw.is_empty() {
            return Some((format!("!({})", lower_cond(ctx, &recv)?), CValTy::Bool));
        }
        if matches!(cname, "==" | "!=") && pos.len() == 1 && kw.is_empty() {
            return lower_eq_cmp(ctx, &recv, &pos[0], cname == "!=");
        }
        if cname == "[]" && pos.len() == 1 && kw.is_empty() {
            let key_name = prism_util::as_symbol_or_string(&pos[0])?;
            if let Some(rname) = bare_call_name(&recv) {
                return match rname {
                    "params" if !ctx.returns_option => Some((format!("cable_query_param(query, {})", rust_str(&key_name)), CValTy::OptStr)),
                    "headers" => Some((format!("headers.get({}).and_then(|v| v.to_str().ok()).map(str::to_string)", rust_str(&key_name)), CValTy::OptStr)),
                    "cookies" => Some((lower_cookie_helper(ctx.ir, &key_name, "raw"), CValTy::OptStr)),
                    _ => None,
                };
            }
            if let Some(rc) = recv.as_call_node() {
                if rc.receiver().as_ref().and_then(bare_call_name) == Some("cookies") && rc.arguments().is_none() {
                    let sub = std::str::from_utf8(rc.name().as_slice()).ok()?;
                    if matches!(sub, "signed" | "encrypted") {
                        return Some((lower_cookie_helper(ctx.ir, &key_name, sub), CValTy::OptStr));
                    }
                }
            }
            return None;
        }
        if let Some(res) = try_lower_sql_call(ctx, &call) { return Some(res); }
        let (re, rt) = lower_val(ctx, &recv)?;
        if pos.is_empty() && kw.is_empty() {
            match cname {
                "nil?" => return Some((match rt {
                    CValTy::OptStr | CValTy::OptInt | CValTy::OptBool | CValTy::OptRecord(_) => format!("({re}).is_none()"),
                    CValTy::Nil => "true".to_string(),
                    _ => format!("{{ let _ = &({re}); false }}"),
                }, CValTy::Bool)),
                "empty?" => return Some((match rt {
                    CValTy::Str => format!("({re}).is_empty()"),
                    CValTy::OptStr => format!("({re}).as_deref().is_none_or(str::is_empty)"),
                    CValTy::Nil => "true".to_string(),
                    _ => return None,
                }, CValTy::Bool)),
                "blank?" => return Some((match rt {
                    CValTy::Str => format!("({re}).trim().is_empty()"),
                    CValTy::OptStr => format!("({re}).as_deref().is_none_or(|s| s.trim().is_empty())"),
                    CValTy::OptInt | CValTy::OptBool | CValTy::OptRecord(_) => format!("({re}).is_none()"),
                    CValTy::Nil => "true".to_string(),
                    _ => format!("{{ let _ = &({re}); false }}"),
                }, CValTy::Bool)),
                "present?" => return Some((match rt {
                    CValTy::Str => format!("!({re}).trim().is_empty()"),
                    CValTy::OptStr => format!("({re}).as_deref().is_some_and(|s| !s.trim().is_empty())"),
                    CValTy::OptInt | CValTy::OptBool | CValTy::OptRecord(_) => format!("({re}).is_some()"),
                    CValTy::Nil => "false".to_string(),
                    _ => format!("{{ let _ = &({re}); true }}"),
                }, CValTy::Bool)),
                "to_s" => return Some((match rt {
                    CValTy::Str => re,
                    CValTy::OptStr => format!("({re}).unwrap_or_default()"),
                    CValTy::Int | CValTy::Bool => format!("({re}).to_string()"),
                    CValTy::OptInt | CValTy::OptBool => format!("({re}).map(|v| v.to_string()).unwrap_or_default()"),
                    CValTy::Nil => "String::new()".to_string(),
                    CValTy::Record(_) | CValTy::OptRecord(_) => return None,
                }, CValTy::Str)),
                "to_i" => return Some((match rt {
                    CValTy::Int => re,
                    CValTy::OptInt => format!("({re}).unwrap_or(0_i64)"),
                    CValTy::Str => format!("({re}).parse::<i64>().unwrap_or(0_i64)"),
                    CValTy::OptStr => format!("({re}).as_deref().and_then(|s| s.parse::<i64>().ok()).unwrap_or(0_i64)"),
                    CValTy::Bool => format!("i64::from({re})"),
                    CValTy::Nil => "0_i64".to_string(),
                    _ => return None,
                }, CValTy::Int)),
                "strip" | "trim" => return Some(match rt {
                    CValTy::Str => (format!("({re}).trim().to_string()"), CValTy::Str),
                    CValTy::OptStr => (format!("({re}).map(|s| s.trim().to_string())"), CValTy::OptStr),
                    _ => return None,
                }),
                _ => {}
            }
            if let CValTy::Record(ref rec_name) | CValTy::OptRecord(ref rec_name) = rt {
                let is_opt = matches!(rt, CValTy::OptRecord(_));
                let fident = safe_local_ident(cname);
                if let Some(f) = ctx.ir.sql.records.iter().find(|r| r.name == *rec_name).and_then(|r| r.fields.iter().find(|f| f.name == cname)) {
                    let out_ty = cval_from_scalar(f.ty, is_opt);
                    let code = if is_opt { format!("({re}).as_ref().map(|__r| __r.{fident}.clone())") }
                    else if f.ty == ScalarType::String { format!("({re}).{fident}.clone()") }
                    else { format!("({re}).{fident}") };
                    return Some((code, out_ty));
                }
            }
        }
        return None;
    }
    if pos.is_empty() && kw.is_empty() {
        if let Some(ty) = ctx.vars.get(cname).cloned() {
            let ident = safe_local_ident(cname);
            let code = match ty {
                CValTy::Int | CValTy::OptInt | CValTy::Bool | CValTy::OptBool => ident,
                CValTy::Nil => "None::<String>".to_string(),
                _ => format!("{ident}.clone()"),
            };
            return Some((code, ty));
        }
    }
    match cname {
        "header" if pos.len() == 1 && kw.is_empty() => {
            let k = prism_util::as_symbol_or_string(&pos[0])?;
            Some((format!("headers.get({}).and_then(|v| v.to_str().ok()).map(str::to_string)", rust_str(&k)), CValTy::OptStr))
        }
        "cookie" if pos.len() == 1 => {
            let k = prism_util::as_symbol_or_string(&pos[0])?;
            let signed = kw.get("signed").and_then(prism_util::as_bool).unwrap_or(true);
            Some((lower_cookie_helper(ctx.ir, &k, if signed && ctx.ir.needs_web_crypto() { "signed" } else { "raw" }), CValTy::OptStr))
        }
        "signed_cookie" if pos.len() == 1 && kw.is_empty() => {
            let k = prism_util::as_symbol_or_string(&pos[0])?;
            Some((lower_cookie_helper(ctx.ir, &k, "signed"), CValTy::OptStr))
        }
        "encrypted_cookie" if pos.len() == 1 && kw.is_empty() => {
            let k = prism_util::as_symbol_or_string(&pos[0])?;
            Some((lower_cookie_helper(ctx.ir, &k, "encrypted"), CValTy::OptStr))
        }
        _ => try_lower_helper_call(ctx, &call).or_else(|| try_lower_sql_call(ctx, &call)),
    }
}
