//! ActionCable WebSocket runtime and channel callback emitter.

use crate::emit::body::{rust_str, safe_local_ident, split_call_args};
use crate::emit::cable_tpl::CABLE_RUNTIME_TPL;
use crate::ir::AxumIr;
use crate::ir_cable::{CableChannelSpec, CablePerformSpec};
use r2r_core::prism_util;
use r2r_core::types::ScalarType;
use r2r_sql::QueryReturn;
use std::collections::BTreeMap;
use std::fmt::Write as _;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CVar { User, RoomId, Data, Str, Int, Bool }

struct CbCtx {
    vars: BTreeMap<String, CVar>,
}

/// Emit `src/cable.rs` for the `cable` block declared in `ir`.
pub fn emit_cable_rs(ir: &AxumIr) -> String {
    let Some(ref cable) = ir.cable else { return String::new(); };
    let mut out = String::new();
    out.push_str("//! Generated ActionCable WebSocket endpoint and channel runtime.\n");
    out.push_str("#![allow(dead_code, unused_variables)]\n\n");
    if ir.sql.database.is_some() {
        out.push_str("type CableDb = std::sync::Arc<crate::db::DbHandle>;\n\n");
    } else {
        out.push_str("type CableDb = ();\n\n");
    }
    out.push_str(CABLE_RUNTIME_TPL);
    out.push('\n');
    emit_auth_fn(&mut out, ir, cable.authenticate_with.as_deref());
    emit_upgrade_fn(&mut out, ir.sql.database.is_some());
    emit_admit_fn(&mut out, ir, &cable.channels);
    emit_lifecycle_fn(&mut out, &cable.channels, true);
    emit_lifecycle_fn(&mut out, &cable.channels, false);
    emit_perform_fn(&mut out, &cable.channels);
    out
}

fn emit_auth_fn(out: &mut String, ir: &AxumIr, auth_sym: Option<&str>) {
    out.push_str("fn cable_authenticate(headers: &axum::http::HeaderMap) -> Option<CableUser> {\n");
    let Some(sym) = auth_sym else {
        out.push_str("    Some(CableUser { id: 0, key: \"anonymous\".to_string(), name: \"anonymous\".to_string() })\n}\n\n");
        return;
    };
    let has_web_crypto = ir.needs_web_crypto();
    if has_web_crypto {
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

fn emit_upgrade_fn(out: &mut String, has_db: bool) {
    if has_db {
        out.push_str("/// Axum WebSocket upgrade handler for the ActionCable endpoint.\n");
        out.push_str("pub async fn cable_upgrade(axum::extract::State(db): axum::extract::State<std::sync::Arc<crate::db::DbHandle>>, ws: axum::extract::ws::WebSocketUpgrade, headers: axum::http::HeaderMap) -> axum::response::Response {\n");
    } else {
        out.push_str("/// Axum WebSocket upgrade handler for the ActionCable endpoint.\n");
        out.push_str("pub async fn cable_upgrade(ws: axum::extract::ws::WebSocketUpgrade, headers: axum::http::HeaderMap) -> axum::response::Response {\n");
        out.push_str("    let db: CableDb = ();\n");
    }
    out.push_str("    let auth_user = cable_authenticate(&headers);\n");
    out.push_str("    ws.protocols([\"actioncable-v1-json\"]).on_upgrade(move |socket| async move {\n");
    out.push_str("        match auth_user {\n");
    out.push_str("            Some(user) => run_cable_session(socket, user, db).await,\n");
    out.push_str("            None => send_unauthorized_and_close(socket).await,\n");
    out.push_str("        }\n");
    out.push_str("    })\n");
    out.push_str("}\n\n");
}

fn setting_secret_expr(ir: &AxumIr, sname: &str) -> String {
    if let Some(s) = ir.settings.iter().find(|x| x.name == sname) {
        let def = match s.default.as_deref() {
            Some(d) => format!("Some({})", rust_str(d)),
            None => "None".to_string(),
        };
        return format!("crate::rails_crypto::setting_secret_bytes({}, {def})", rust_str(&s.env));
    }
    let (env, def) = ir.resolved_secret_env();
    let def_code = match def {
        Some(d) => format!("Some({})", rust_str(d)),
        None => "None".to_string(),
    };
    format!("crate::rails_crypto::setting_secret_bytes({}, {def_code})", rust_str(env))
}

fn to_pascal_ident(s: &str) -> String {
    s.split('_')
        .filter(|p| !p.is_empty())
        .map(|part| {
            let mut c = part.chars();
            match c.next() {
                None => String::new(),
                Some(f) => f.to_ascii_uppercase().to_string() + c.as_str(),
            }
        })
        .collect()
}

fn map_sql_arg_expr(arg_name: &str, ty: ScalarType, room_param: Option<&str>) -> String {
    let is_room = room_param.is_some_and(|rp| rp == arg_name) || arg_name == "room_id" || arg_name == "room";
    let is_user = arg_name.contains("user") || arg_name == "member_id";
    match (is_room, is_user, ty) {
        (true, _, ScalarType::String) => "room_id.to_string()".to_string(),
        (true, _, ScalarType::I32) => "room_id as i32".to_string(),
        (true, _, _) => "room_id".to_string(),
        (false, true, ScalarType::String) => "conn.user.key.clone()".to_string(),
        (false, true, ScalarType::I32) => "conn.user.id as i32".to_string(),
        (false, true, _) => "conn.user.id".to_string(),
        (false, false, ScalarType::String) => "String::new()".to_string(),
        (false, false, ScalarType::Bool) => "false".to_string(),
        (false, false, ScalarType::F64) => "0.0_f64".to_string(),
        (false, false, ScalarType::I32) => "0_i32".to_string(),
        (false, false, ScalarType::I64) => "0_i64".to_string(),
    }
}

fn emit_member_and_subscribe_sql(out: &mut String, ir: &AxumIr, ch: &CableChannelSpec, rparam: Option<&str>) {
    if let Some(ref qname) = ch.member_of {
        if ir.sql.database.is_some() {
            if let Some(q) = ir.sql.queries.iter().find(|q| &q.name == qname) {
                let fields: Vec<String> = q.args.iter().map(|a| format!("{}: {}", a.name, map_sql_arg_expr(&a.name, a.ty, rparam))).collect();
                let call_args = if fields.is_empty() {
                    "db".to_string()
                } else {
                    format!("db, &crate::db::{}Params {{ {} }}", to_pascal_ident(qname), fields.join(", "))
                };
                let check = match q.returns {
                    QueryReturn::Scalar(ScalarType::I64 | ScalarType::I32) => "matches!(__m, Ok(n) if n > 0)",
                    QueryReturn::Scalar(ScalarType::Bool) => "matches!(__m, Ok(true))",
                    QueryReturn::Scalar(ScalarType::String) => "matches!(__m, Ok(ref s) if !s.is_empty())",
                    QueryReturn::OptionalRecord(_) => "matches!(__m, Ok(Some(_)))",
                    QueryReturn::ListRecord(_) => "matches!(__m, Ok(ref v) if !v.is_empty())",
                    QueryReturn::Record(_) => "__m.is_ok()",
                    QueryReturn::Scalar(ScalarType::F64) => "matches!(__m, Ok(n) if n > 0.0)",
                };
                let _ = writeln!(out, "            let __m = crate::db::{qname}({call_args}).await;");
                let _ = writeln!(out, "            if !({check}) {{ return None; }}");
            }
        } else {
            out.push_str("            if room_id <= 0 { return None; }\n");
        }
    }
    if let Some(ref ename) = ch.on_subscribe {
        if ir.sql.database.is_some() {
            if let Some(e) = ir.sql.executes.iter().find(|e| &e.name == ename) {
                let fields: Vec<String> = e.args.iter().map(|a| format!("{}: {}", a.name, map_sql_arg_expr(&a.name, a.ty, rparam))).collect();
                let call_args = if fields.is_empty() {
                    "db".to_string()
                } else {
                    format!("db, &crate::db::{}Params {{ {} }}", to_pascal_ident(ename), fields.join(", "))
                };
                let _ = writeln!(out, "            let _ = crate::db::{ename}({call_args}).await;");
            }
        }
    }
}

fn emit_admit_fn(out: &mut String, ir: &AxumIr, channels: &[CableChannelSpec]) {
    out.push_str("async fn cable_admit(conn: &CableConn, db: &CableDb, identifier: &str, id_val: &serde_json::Value) -> Option<CableSub> {\n");
    out.push_str("    let ch_class = id_val.get(\"channel\").and_then(|v| v.as_str())?;\n");
    out.push_str("    match ch_class {\n");
    for ch in channels {
        let _ = writeln!(out, "        {} => {{", rust_str(&ch.class_name));
        if let Some(ref sname) = ch.signed_stream {
            out.push_str("            let signed_name = id_val.get(\"signed_stream_name\").and_then(|v| v.as_str())?;\n");
            let _ = writeln!(out, "            let secret = {};", setting_secret_expr(ir, sname));
            out.push_str("            let stream = crate::rails_crypto::verify_turbo_signed_stream_name(&secret, signed_name)?;\n");
            if ch.member_of.is_some() {
                out.push_str("            let room_id = parse_stream_room_id(&stream)?;\n");
                emit_member_and_subscribe_sql(out, ir, ch, None);
                let _ = writeln!(
                    out,
                    "            Some(CableSub {{ identifier: identifier.to_string(), channel_class: {}.to_string(), streams: vec![stream], room_id: Some(room_id) }})",
                    rust_str(&ch.class_name),
                );
            } else {
                out.push_str("            let parsed_room = parse_stream_room_id(&stream);\n");
                let _ = writeln!(
                    out,
                    "            Some(CableSub {{ identifier: identifier.to_string(), channel_class: {}.to_string(), streams: vec![stream], room_id: parsed_room }})",
                    rust_str(&ch.class_name),
                );
            }
        } else if let Some(ref rparam) = ch.room_param {
            let _ = writeln!(out, "            let room_id = parse_identifier_int(id_val, {})?;", rust_str(rparam));
            emit_member_and_subscribe_sql(out, ir, ch, Some(rparam));
            let stream_expr = if let Some((ref params, ref body)) = ch.stream_for {
                let mut vars = BTreeMap::new();
                if params.len() == 1 {
                    vars.insert(params[0].clone(), CVar::RoomId);
                } else if params.len() >= 2 {
                    vars.insert(params[0].clone(), CVar::User);
                    vars.insert(params[1].clone(), CVar::RoomId);
                }
                let eval = lower_cb_expr(&vars, body).unwrap_or_else(|| "room_id.to_string()".to_string());
                let prefix = format!("{}:", ch.channel_name);
                format!(
                    "{{ let __sf = {eval}; if __sf.starts_with({}) {{ __sf }} else {{ format!(\"{}:{{__sf}}\") }} }}",
                    rust_str(&prefix),
                    ch.channel_name,
                )
            } else {
                format!("format!(\"{}:{{room_id}}\")", ch.channel_name)
            };
            let _ = writeln!(
                out,
                "            Some(CableSub {{ identifier: identifier.to_string(), channel_class: {}.to_string(), streams: vec![{stream_expr}], room_id: Some(room_id) }})",
                rust_str(&ch.class_name),
            );
        } else if let Some((ref params, ref body)) = ch.stream_from {
            let mut vars = BTreeMap::new();
            if let Some(p0) = params.first() {
                vars.insert(p0.clone(), CVar::User);
            }
            let eval = lower_cb_expr(&vars, body).unwrap_or_else(|| format!("{}.to_string()", rust_str(&ch.channel_name)));
            let _ = writeln!(
                out,
                "            Some(CableSub {{ identifier: identifier.to_string(), channel_class: {}.to_string(), streams: vec![{eval}], room_id: None }})",
                rust_str(&ch.class_name),
            );
        } else {
            let _ = writeln!(
                out,
                "            Some(CableSub {{ identifier: identifier.to_string(), channel_class: {}.to_string(), streams: Vec::new(), room_id: None }})",
                rust_str(&ch.class_name),
            );
        }
        out.push_str("        }\n");
    }
    out.push_str("        _ => None,\n    }\n}\n\n");
}

fn emit_lifecycle_fn(out: &mut String, channels: &[CableChannelSpec], is_after: bool) {
    let fn_name = if is_after { "cable_after_subscribe" } else { "cable_on_unsubscribe" };
    let _ = writeln!(out, "async fn {fn_name}(conn: &CableConn, db: &CableDb, sub: &CableSub) {{");
    let mut any = false;
    for ch in channels {
        let cb = if is_after { ch.after_subscribe.as_ref() } else { ch.on_unsubscribe.as_ref() };
        if let Some((params, body)) = cb {
            if !any {
                out.push_str("    let room_id = sub.room_id.unwrap_or(0);\n");
                out.push_str("    match sub.channel_class.as_str() {\n");
                any = true;
            }
            let mut vars = BTreeMap::new();
            if params.len() == 1 {
                let p0 = &params[0];
                if ch.room_param.as_deref() == Some(p0.as_str()) || p0 == "room_id" || p0 == "room" {
                    vars.insert(p0.clone(), CVar::RoomId);
                } else {
                    vars.insert(p0.clone(), CVar::User);
                }
            } else if params.len() >= 2 {
                vars.insert(params[0].clone(), CVar::User);
                vars.insert(params[1].clone(), CVar::RoomId);
            }
            let _ = writeln!(out, "        {} => {{", rust_str(&ch.class_name));
            let lowered = lower_cb_body(&vars, body, 12);
            out.push_str(&lowered);
            out.push_str("        }\n");
        }
    }
    if any {
        out.push_str("        _ => {}\n    }\n");
    }
    out.push_str("}\n\n");
}

fn bind_perform_vars(ch: &CableChannelSpec, perf: &CablePerformSpec) -> BTreeMap<String, CVar> {
    let mut vars = BTreeMap::new();
    let p = &perf.params;
    if p.is_empty() {
        return vars;
    }
    vars.insert(p[0].clone(), CVar::User);
    if p.len() == 2 {
        let p1 = &p[1];
        if ch.room_param.is_some()
            && (ch.room_param.as_deref() == Some(p1.as_str()) || p1 == "room_id" || p1 == "room")
        {
            vars.insert(p1.clone(), CVar::RoomId);
        } else {
            vars.insert(p1.clone(), CVar::Data);
        }
    } else if p.len() >= 3 {
        vars.insert(p[1].clone(), CVar::RoomId);
        vars.insert(p[2].clone(), CVar::Data);
    }
    vars
}

fn emit_perform_fn(out: &mut String, channels: &[CableChannelSpec]) {
    out.push_str("async fn cable_perform(conn: &CableConn, db: &CableDb, sub: &CableSub, action: &str, data: &serde_json::Value) {\n");
    let has_any = channels.iter().any(|c| !c.performs.is_empty());
    if !has_any {
        out.push_str("}\n");
        return;
    }
    out.push_str("    let room_id = sub.room_id.unwrap_or(0);\n");
    out.push_str("    match (sub.channel_class.as_str(), action) {\n");
    for ch in channels {
        for perf in &ch.performs {
            let vars = bind_perform_vars(ch, perf);
            let _ = writeln!(out, "        ({}, {}) => {{", rust_str(&ch.class_name), rust_str(&perf.action));
            out.push_str(&lower_cb_body(&vars, &perf.body_source, 12));
            out.push_str("        }\n");
        }
    }
    out.push_str("        _ => {}\n    }\n}\n");
}

fn lower_cb_expr(vars: &BTreeMap<String, CVar>, src: &str) -> Option<String> {
    let parsed = ruby_prism::parse(src.as_bytes());
    if parsed.errors().next().is_some() { return None; }
    let stmt = parsed.node().as_program_node()?.statements().body().iter().next()?;
    let mut ctx = CbCtx { vars: vars.clone() };
    cb_string(&mut ctx, &stmt)
}

fn lower_cb_body(vars: &BTreeMap<String, CVar>, src: &str, indent: usize) -> String {
    let parsed = ruby_prism::parse(src.as_bytes());
    if parsed.errors().next().is_some() { return String::new(); }
    let Some(stmts) = parsed.node().as_program_node().map(|p| p.statements()) else { return String::new(); };
    let mut ctx = CbCtx { vars: vars.clone() };
    let mut out = String::new();
    for stmt in stmts.body().iter() {
        if let Some(code) = cb_stmt(&mut ctx, &stmt, indent) {
            out.push_str(&code);
            if !code.ends_with('\n') { out.push('\n'); }
        }
    }
    out
}

fn cb_stmt(ctx: &mut CbCtx, node: &ruby_prism::Node<'_>, indent: usize) -> Option<String> {
    let pad = " ".repeat(indent);
    if let Some(lvar) = node.as_local_variable_write_node() {
        let name = std::str::from_utf8(lvar.name().as_slice()).ok()?.to_string();
        let (expr, ty) = cb_val(ctx, &lvar.value())?;
        ctx.vars.insert(name.clone(), ty);
        return Some(format!("{pad}let {} = {expr};", safe_local_ident(&name)));
    }
    if let Some(if_n) = node.as_if_node() {
        let cond = cb_cond(ctx, &if_n.predicate())?;
        let mut body = String::new();
        if let Some(st) = if_n.statements() {
            for s in st.body().iter() { if let Some(c) = cb_stmt(ctx, &s, indent + 4) { body.push_str(&c); body.push('\n'); } }
        }
        return Some(format!("{pad}if {cond} {{\n{body}{pad}}}"));
    }
    if let Some(un_n) = node.as_unless_node() {
        let cond = cb_cond(ctx, &un_n.predicate())?;
        let mut body = String::new();
        if let Some(st) = un_n.statements() {
            for s in st.body().iter() { if let Some(c) = cb_stmt(ctx, &s, indent + 4) { body.push_str(&c); body.push('\n'); } }
        }
        return Some(format!("{pad}if !({cond}) {{\n{body}{pad}}}"));
    }
    let call = node.as_call_node()?;
    let cname = std::str::from_utf8(call.name().as_slice()).ok()?;
    let (pos, kw) = split_call_args(&call)?;
    if call.receiver().is_none() {
        match cname {
            "broadcast_to" if pos.len() == 1 || !kw.is_empty() => {
                let payload = if let Some(p0) = pos.first() {
                    cb_json_string(ctx, p0)?
                } else {
                    cb_kw_json_string(ctx, &kw)?
                };
                return Some(format!("{pad}let __payload = {payload};\n{pad}for __s in &sub.streams {{ broadcast(__s, __payload.clone()); }}"));
            }
            "broadcast" if pos.len() == 2 => {
                let stream = cb_string(ctx, &pos[0])?;
                let payload = cb_json_string(ctx, &pos[1])?;
                return Some(format!("{pad}broadcast(&({stream}), {payload});"));
            }
            "broadcast_turbo" if !pos.is_empty() => {
                let stream = cb_join_stream(ctx, &pos)?;
                let action = kw.get("action").and_then(|n| cb_string(ctx, n))?;
                let target = kw.get("target").and_then(|n| cb_string(ctx, n))?;
                let html = kw.get("html").and_then(|n| cb_string(ctx, n)).unwrap_or_else(|| "String::new()".to_string());
                let ms = kw.get("maintain_scroll").and_then(prism_util::as_bool).unwrap_or(false);
                return Some(format!("{pad}broadcast_turbo(&({stream}), &({action}), &({target}), &({html}), {ms});"));
            }
            "broadcast_append_to" | "broadcast_prepend_to" | "broadcast_replace_to" | "broadcast_update_to" | "broadcast_remove_to" if !pos.is_empty() => {
                let act = cname.trim_start_matches("broadcast_").trim_end_matches("_to");
                let stream = cb_join_stream(ctx, &pos)?;
                let target = kw.get("target").and_then(|n| cb_string(ctx, n))?;
                let html = kw.get("html").and_then(|n| cb_string(ctx, n)).unwrap_or_else(|| "String::new()".to_string());
                let ms = kw.get("maintain_scroll").and_then(prism_util::as_bool).unwrap_or(false);
                return Some(format!("{pad}broadcast_turbo(&({stream}), {}, &({target}), &({html}), {ms});", rust_str(act)));
            }
            "close_remote_connections" if pos.len() == 1 => {
                let ukey = cb_string(ctx, &pos[0])?;
                let rec = kw.get("reconnect").and_then(prism_util::as_bool).unwrap_or(true);
                return Some(format!("{pad}close_remote_connections(&({ukey}), {rec});"));
            }
            _ => {}
        }
    }
    None
}

fn cb_join_stream(ctx: &mut CbCtx, pos: &[ruby_prism::Node<'_>]) -> Option<String> {
    if pos.len() == 1 { return cb_string(ctx, &pos[0]); }
    let mut parts = Vec::new();
    for p in pos { parts.push(cb_string(ctx, p)?); }
    Some(format!("[{}].join(\":\")", parts.join(", ")))
}

fn cb_cond(ctx: &mut CbCtx, node: &ruby_prism::Node<'_>) -> Option<String> {
    let (expr, ty) = cb_val(ctx, node)?;
    Some(match ty {
        CVar::Bool => expr,
        CVar::Int | CVar::RoomId => format!("({expr}) != 0"),
        _ => format!("!({expr}).is_empty()"),
    })
}

fn cb_string(ctx: &mut CbCtx, node: &ruby_prism::Node<'_>) -> Option<String> {
    let (expr, ty) = cb_val(ctx, node)?;
    Some(match ty {
        CVar::Str => expr,
        CVar::User => "conn.user.key.clone()".to_string(),
        CVar::RoomId => "room_id.to_string()".to_string(),
        CVar::Int | CVar::Bool => format!("({expr}).to_string()"),
        CVar::Data => "data.to_string()".to_string(),
    })
}

fn cb_json_val(ctx: &mut CbCtx, node: &ruby_prism::Node<'_>) -> Option<String> {
    if let Some(h) = node.as_hash_node() {
        let mut kvs = Vec::new();
        for e in h.elements().iter() {
            let a = e.as_assoc_node()?;
            kvs.push(format!("{}: {}", rust_str(&prism_util::as_symbol_or_string(&a.key())?), cb_json_val(ctx, &a.value())?));
        }
        return Some(format!("serde_json::json!({{ {} }})", kvs.join(", ")));
    }
    if let Some(kh) = node.as_keyword_hash_node() {
        let mut kvs = Vec::new();
        for e in kh.elements().iter() {
            let a = e.as_assoc_node()?;
            kvs.push(format!("{}: {}", rust_str(&prism_util::as_symbol_or_string(&a.key())?), cb_json_val(ctx, &a.value())?));
        }
        return Some(format!("serde_json::json!({{ {} }})", kvs.join(", ")));
    }
    if let Some(arr) = node.as_array_node() {
        let mut els = Vec::new();
        for e in arr.elements().iter() { els.push(cb_json_val(ctx, &e)?); }
        return Some(format!("serde_json::json!([{}])", els.join(", ")));
    }
    if node.as_nil_node().is_some() { return Some("serde_json::Value::Null".to_string()); }
    let (expr, ty) = cb_val(ctx, node)?;
    Some(match ty {
        CVar::User => "serde_json::json!({ \"id\": conn.user.id, \"name\": conn.user.name })".to_string(),
        CVar::Data => "data.clone()".to_string(),
        _ => format!("serde_json::json!({expr})"),
    })
}

fn cb_json_string(ctx: &mut CbCtx, node: &ruby_prism::Node<'_>) -> Option<String> {
    if node.as_hash_node().is_some() || node.as_keyword_hash_node().is_some() || node.as_array_node().is_some() {
        return Some(format!("({}).to_string()", cb_json_val(ctx, node)?));
    }
    if let Some(c) = node.as_call_node() {
        if c.receiver().is_none() && c.name().as_slice() == b"json_object" {
            let (pos, kw) = split_call_args(&c)?;
            if let Some(p0) = pos.first() { return Some(format!("({}).to_string()", cb_json_val(ctx, p0)?)); }
            return cb_kw_json_string(ctx, &kw);
        }
    }
    cb_string(ctx, node)
}

fn cb_kw_json_string(ctx: &mut CbCtx, kw: &BTreeMap<String, ruby_prism::Node<'_>>) -> Option<String> {
    let mut kvs = Vec::new();
    for (k, v) in kw {
        kvs.push(format!("{}: {}", rust_str(k), cb_json_val(ctx, v)?));
    }
    Some(format!("serde_json::json!({{ {} }}).to_string()", kvs.join(", ")))
}

fn cb_val(ctx: &mut CbCtx, node: &ruby_prism::Node<'_>) -> Option<(String, CVar)> {
    if let Some(s) = prism_util::as_string(node).or_else(|| prism_util::as_symbol(node)) {
        return Some((format!("{}.to_string()", rust_str(&s)), CVar::Str));
    }
    if let Some(i) = prism_util::as_i64(node) { return Some((format!("{i}_i64"), CVar::Int)); }
    if let Some(b) = prism_util::as_bool(node) { return Some((b.to_string(), CVar::Bool)); }
    if let Some(interp) = node.as_interpolated_string_node() {
        let (mut fmt, mut args) = (String::new(), Vec::new());
        for part in interp.parts().iter() {
            if let Some(sn) = part.as_string_node() {
                fmt.push_str(&std::str::from_utf8(sn.unescaped()).ok()?.replace('{', "{{").replace('}', "}}"));
            } else if let Some(emb) = part.as_embedded_statements_node() {
                fmt.push_str("{}");
                args.push(cb_string(ctx, &emb.statements()?.body().iter().next()?)?);
            } else { return None; }
        }
        return Some((format!("format!({}, {})", rust_str(&fmt), args.join(", ")), CVar::Str));
    }
    if let Some(lv) = node.as_local_variable_read_node() {
        let name = std::str::from_utf8(lv.name().as_slice()).ok()?;
        let ty = *ctx.vars.get(name)?;
        return Some(match ty {
            CVar::User => ("conn.user.key.clone()".to_string(), CVar::User),
            CVar::RoomId => ("room_id".to_string(), CVar::RoomId),
            CVar::Data => ("data.clone()".to_string(), CVar::Data),
            CVar::Int | CVar::Bool => (safe_local_ident(name), ty),
            CVar::Str => (format!("{}.clone()", safe_local_ident(name)), CVar::Str),
        });
    }
    let call = node.as_call_node()?;
    let cname = std::str::from_utf8(call.name().as_slice()).ok()?;
    let (pos, kw) = split_call_args(&call)?;
    if let Some(recv) = call.receiver() {
        let recv_ty = recv
            .as_local_variable_read_node()
            .and_then(|l| std::str::from_utf8(l.name().as_slice()).ok())
            .or_else(|| {
                let rc = recv.as_call_node()?;
                (rc.receiver().is_none() && rc.arguments().is_none())
                    .then(|| std::str::from_utf8(rc.name().as_slice()).ok())
                    .flatten()
            })
            .and_then(|n| ctx.vars.get(n).copied());
        if recv_ty == Some(CVar::User) && pos.is_empty() {
            return match cname {
                "id" => Some(("conn.user.id".to_string(), CVar::Int)),
                "name" => Some(("conn.user.name.clone()".to_string(), CVar::Str)),
                "key" => Some(("conn.user.key.clone()".to_string(), CVar::Str)),
                _ => None,
            };
        }
        if recv_ty == Some(CVar::Data) && cname == "[]" && pos.len() == 1 {
            let k = prism_util::as_symbol_or_string(&pos[0])?;
            return Some((format!("cable_json_field(data, {})", rust_str(&k)), CVar::Str));
        }
        return None;
    }
    if pos.is_empty() && kw.is_empty() {
        if let Some(&ty) = ctx.vars.get(cname) {
            return Some(match ty {
                CVar::User => ("conn.user.key.clone()".to_string(), CVar::User),
                CVar::RoomId => ("room_id".to_string(), CVar::RoomId),
                CVar::Data => ("data.clone()".to_string(), CVar::Data),
                CVar::Int | CVar::Bool => (safe_local_ident(cname), ty),
                CVar::Str => (format!("{}.clone()", safe_local_ident(cname)), CVar::Str),
            });
        }
    }
    match cname {
        "global_id_param" if pos.len() == 2 => {
            let model = cb_string(ctx, &pos[0])?;
            let (id_e, id_t) = cb_val(ctx, &pos[1])?;
            let id_code = if matches!(id_t, CVar::Int | CVar::RoomId) { id_e } else { format!("({id_e}).parse::<i64>().unwrap_or(0)") };
            let app = kw.get("app").and_then(|n| cb_string(ctx, n))?;
            Some((format!("crate::rails_crypto::global_id_param(&({model}), {id_code}, &({app}))"), CVar::Str))
        }
        "cable_subscribers?" if pos.len() == 1 => {
            Some((format!("cable_subscribers(&({}))", cb_string(ctx, &pos[0])?), CVar::Bool))
        }
        "json_object" => {
            if let Some(p0) = pos.first() { return Some((format!("({}).to_string()", cb_json_val(ctx, p0)?), CVar::Str)); }
            Some((cb_kw_json_string(ctx, &kw)?, CVar::Str))
        }
        _ => None,
    }
}
