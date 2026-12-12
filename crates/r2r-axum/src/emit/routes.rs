use crate::emit::body::{self, embedded_file_const};
use crate::ir::{AxumIr, ParamFieldSpec, ParamSource, ParamsSpec};
use r2r_core::type_defs::{emit_newtype_rust, emit_tagged_enum_rust};
use r2r_core::types::ScalarType;
use std::fmt::Write as _;

fn rust_str(s: &str) -> String {
    serde_json::to_string(s).unwrap_or_else(|_| "\"\"".to_string())
}

fn split_prefix_param(seg: &str) -> Option<(&str, &str)> {
    let (pre, p) = seg.split_once(':')?;
    let non_alnum = !pre.is_empty() && !pre.chars().last().unwrap_or('a').is_ascii_alphanumeric();
    (non_alnum && !p.is_empty() && p.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')).then_some((pre, p))
}

pub(crate) fn axum_route_path(path: &str) -> String {
    path.split('/').map(|seg| {
        if let Some(p) = seg.strip_prefix(':').filter(|p| !p.is_empty()) { format!("{{{p}}}") }
        else if let Some(r) = seg.strip_prefix('*').filter(|r| !r.is_empty()) { format!("{{*{r}}}") }
        else if let Some((pre, p)) = split_prefix_param(seg) { format!("{pre}{{{p}}}") }
        else { seg.to_string() }
    }).collect::<Vec<_>>().join("/")
}

pub(crate) fn extract_route_path_params(path: &str) -> Vec<String> {
    path.split('/').filter_map(|seg| {
        if let Some(p) = seg.strip_prefix(':').or_else(|| seg.strip_prefix('*')).filter(|p| !p.is_empty()) { return Some(p.to_string()); }
        if let Some(inner) = seg.strip_prefix('{').and_then(|s| s.strip_suffix('}')) {
            let p = inner.strip_prefix('*').unwrap_or(inner);
            return (!p.is_empty()).then(|| p.to_string());
        }
        split_prefix_param(seg).map(|(_, p)| p.to_string())
    }).collect()
}

fn emit_t7c_auth_guard(ir: &AxumIr, guard: &crate::ir_auth::RouteAuthGuard, action: &str) -> String {
    let Some(auth) = ir.auth.as_ref() else { return String::new() };
    let scope_mask = auth.scope_mask(&guard.required_scopes).unwrap_or(0);
    let scope_names = guard.required_scopes.join(" ");
    let role_lits: Vec<String> = guard.required_roles.iter().map(|r| rust_str(r)).collect();
    let pack_expr = match guard.pack.as_deref() {
        Some(p) => format!("Some({})", rust_str(p)),
        None => "None".to_string(),
    };
    format!(
        "    let current_principal = match crate::auth::authorize_http_request(&headers, {}, {scope_mask}u64, {}, &[{}], {pack_expr}) {{\n        Ok(p) => p,\n        Err(resp) => return resp,\n    }};\n    let _ = &current_principal;\n",
        rust_str(action), rust_str(&scope_names), role_lits.join(", "),
    )
}

fn emit_field_check(out: &mut String, f: &ParamFieldSpec) {
    if f.is_upload {
        return;
    }
    let name = &f.name;
    let check_inner = |out: &mut String, binding: &str, indent: &str| {
        if f.ty == ScalarType::String {
            if let Some(min_len) = f.min_length {
                let _ = writeln!(out, "{indent}if {binding}.chars().count() < {min_len} {{");
                let _ = writeln!(out, "{indent}    errors.push(({}.to_string(), format!(\"{name} must be at least {min_len} characters\")));", rust_str(name));
                let _ = writeln!(out, "{indent}}}");
            }
            if let Some(max_len) = f.max_length {
                let _ = writeln!(out, "{indent}if {binding}.chars().count() > {max_len} {{");
                let _ = writeln!(out, "{indent}    errors.push(({}.to_string(), format!(\"{name} must be at most {max_len} characters\")));", rust_str(name));
                let _ = writeln!(out, "{indent}}}");
            }
        }
        if matches!(f.ty, ScalarType::I32 | ScalarType::I64 | ScalarType::F64) {
            if let Some(ref min) = f.min {
                let _ = writeln!(out, "{indent}if *{binding} < {min} {{");
                let _ = writeln!(out, "{indent}    errors.push(({}.to_string(), \"{name} must be >= {min}\".to_string()));", rust_str(name));
                let _ = writeln!(out, "{indent}}}");
            }
            if let Some(ref max) = f.max {
                let _ = writeln!(out, "{indent}if *{binding} > {max} {{");
                let _ = writeln!(out, "{indent}    errors.push(({}.to_string(), \"{name} must be <= {max}\".to_string()));", rust_str(name));
                let _ = writeln!(out, "{indent}}}");
            }
        }
    };

    if f.min_length.is_none() && f.max_length.is_none() && f.min.is_none() && f.max.is_none() {
        return;
    }
    if f.optional {
        let _ = writeln!(out, "        if let Some(ref val) = self.{name} {{");
        check_inner(out, "val", "            ");
        let _ = writeln!(out, "        }}");
    } else {
        let _ = writeln!(out, "        let val = &self.{name};");
        check_inner(out, "val", "        ");
    }
}

fn emit_params_struct(out: &mut String, p: &ParamsSpec) {
    let has_upload = p.fields.iter().any(|f| f.is_upload);
    let derive = if has_upload {
        if p.contains_f64() { "#[derive(Debug, Clone, PartialEq)]" } else { "#[derive(Debug, Clone, PartialEq, Eq)]" }
    } else if p.contains_f64() {
        "#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]"
    } else {
        "#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]"
    };
    let _ = writeln!(out, "{derive}");
    let _ = writeln!(out, "pub struct {} {{", p.name);
    for f in &p.fields {
        if f.optional && !has_upload {
            let _ = writeln!(out, "    #[serde(default)]");
        }
        let _ = writeln!(out, "    pub {}: {},", f.name, f.rust_type());
    }
    let _ = writeln!(out, "}}");
    let _ = writeln!(out);
    let _ = writeln!(out, "impl {} {{", p.name);
    let _ = writeln!(out, "    pub fn check(&self) -> Vec<(String, String)> {{");
    let has_checks = p.fields.iter().any(|f| {
        f.min.is_some() || f.max.is_some() || f.min_length.is_some() || f.max_length.is_some()
    });
    let mut_kw = if has_checks { "mut " } else { "" };
    let _ = writeln!(out, "        let {mut_kw}errors = Vec::new();");
    for f in &p.fields {
        emit_field_check(out, f);
    }
    let _ = writeln!(out, "        errors");
    let _ = writeln!(out, "    }}");
    let _ = writeln!(out, "}}");
    let _ = writeln!(out);
}

fn emit_split_params_structs(out: &mut String, p: &ParamsSpec) {
    if !crate::emit::body_sql_web::params_have_split(p) {
        return;
    }
    for source in [ParamSource::Query, ParamSource::Form, ParamSource::Json] {
        let fields = crate::emit::body_sql_web::split_params_fields(p, source);
        if fields.is_empty() {
            continue;
        }
        let Some(name) = crate::emit::body_sql_web::split_params_type(&p.name, source) else {
            continue;
        };
        let derive = if p.contains_f64() {
            "#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]"
        } else {
            "#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]"
        };
        let _ = writeln!(out, "{derive}");
        let _ = writeln!(out, "pub struct {name} {{");
        for f in fields {
            if f.optional {
                let _ = writeln!(out, "    #[serde(default)]");
            }
            let _ = writeln!(out, "    pub {}: {},", f.name, f.rust_type());
        }
        let _ = writeln!(out, "}}");
        let _ = writeln!(out);
    }
}

/// Emit `src/routes.rs` with typed params, Lang-2 types, static/file descriptors, and `router()`.
pub fn emit_routes_rs(ir: &AxumIr) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "// Generated by r2r-axum for `{}`.", ir.name);
    out.push_str("#![allow(dead_code)]\n\n");
    if !ir.routes.is_empty() || !ir.serve_files.is_empty() || !ir.statics.is_empty() || ir.not_found.is_some() || ir.has_channels() || ir.has_inbound_webhooks() {
        out.push_str("use axum::response::IntoResponse;\n");
    }
    let has_oauth = ir.auth.as_ref().and_then(|a| a.oauth2.as_ref()).is_some();
    if !ir.routes.is_empty() || !ir.serve_files.is_empty() || !ir.statics.is_empty() || has_oauth || ir.has_channels() || ir.has_inbound_webhooks() {
        out.push_str("use axum::routing;\n");
    }
    out.push_str("use axum::Router;\n\n");
    if ir.proxy_fallback.is_some() {
        out.push_str("use crate::proxy_fallback;\n");
    }


    if ir.has_sql() {
        out.push_str(
            "impl crate::db::ByteSink for bytes::BytesMut {\n\
             \x20   #[inline]\n\
             \x20   fn push_bytes(&mut self, bytes: &[u8]) {\n\
             \x20       self.extend_from_slice(bytes);\n\
             \x20   }\n\
             \x20   #[inline]\n\
             \x20   fn push_byte(&mut self, byte: u8) {\n\
             \x20       self.extend_from_slice(&[byte]);\n\
             \x20   }\n\
             }\n\n",
        );
        if ir.has_views() {
            out.push_str(
                "impl crate::views::HtmlByteSink for bytes::BytesMut {\n\
                 \x20   #[inline]\n\
                 \x20   fn push_bytes(&mut self, bytes: &[u8]) {\n\
                 \x20       self.extend_from_slice(bytes);\n\
                 \x20   }\n\
                 \x20   #[inline]\n\
                 \x20   fn push_byte(&mut self, byte: u8) {\n\
                 \x20       self.extend_from_slice(&[byte]);\n\
                 \x20   }\n\
                 }\n\n\
                 #[inline]\n\
                 fn fmt_i64_stack(v: i64, buf: &mut [u8; 24]) -> &str {\n\
                 \x20   let mut n = v.unsigned_abs();\n\
                 \x20   let mut pos = buf.len();\n\
                 \x20   loop {\n\
                 \x20       pos -= 1;\n\
                 \x20       buf[pos] = b'0' + (n % 10) as u8;\n\
                 \x20       n /= 10;\n\
                 \x20       if n == 0 { break; }\n\
                 \x20   }\n\
                 \x20   if v < 0 { pos -= 1; buf[pos] = b'-'; }\n\
                 \x20   std::str::from_utf8(&buf[pos..]).unwrap_or(\"\")\n\
                 }\n\n\
                 struct HtmlStackBuf<'a> { buf: &'a mut [u8], len: usize }\n\
                 impl std::fmt::Write for HtmlStackBuf<'_> {\n\
                 \x20   fn write_str(&mut self, s: &str) -> std::fmt::Result {\n\
                 \x20       let bytes = s.as_bytes();\n\
                 \x20       let take = bytes.len().min(self.buf.len().saturating_sub(self.len));\n\
                 \x20       self.buf[self.len..self.len + take].copy_from_slice(&bytes[..take]);\n\
                 \x20       self.len += take;\n\
                 \x20       Ok(())\n\
                 \x20   }\n\
                 }\n\n\
                 #[inline]\n\
                 fn fmt_f64_stack(v: f64, buf: &mut [u8; 64]) -> &str {\n\
                 \x20   let len = {\n\
                 \x20       let mut w = HtmlStackBuf { buf, len: 0 };\n\
                 \x20       let _ = std::fmt::Write::write_fmt(&mut w, format_args!(\"{v}\"));\n\
                 \x20       w.len\n\
                 \x20   };\n\
                 \x20   std::str::from_utf8(&buf[..len]).unwrap_or(\"\")\n\
                 }\n\n",
            );
        }
    }

    for te in &ir.tagged_enums {
        out.push_str(&emit_tagged_enum_rust(te));
        out.push('\n');
    }
    for nt in &ir.newtypes {
        out.push_str(&emit_newtype_rust(nt));
        out.push('\n');
    }
    for p in &ir.params {
        emit_params_struct(&mut out, p);
        emit_split_params_structs(&mut out, p);
    }

    out.push_str("#[derive(Debug, Clone, Copy, PartialEq, Eq)]\n");
    out.push_str("pub struct RouteDescriptor {\n");
    out.push_str("    pub method: &'static str,\n");
    out.push_str("    pub path: &'static str,\n");
    out.push_str("    pub params: Option<&'static str>,\n");
    out.push_str("    pub description: &'static str,\n");
    out.push_str("}\n\n");
    out.push_str("pub const ROUTE_TABLE: &[RouteDescriptor] = &[\n");
    for r in &ir.routes {
        let params_lit = match &r.params {
            Some(p) => format!("Some({})", rust_str(p)),
            None => "None".to_string(),
        };
        let desc = r.description.as_deref().unwrap_or("");
        let _ = writeln!(
            out,
            "    RouteDescriptor {{ method: {}, path: {}, params: {params_lit}, description: {} }},",
            rust_str(r.method.as_upper()),
            rust_str(&r.path),
            rust_str(desc),
        );
    }
    out.push_str("];\n\n");

    if !ir.statics.is_empty() {
        out.push_str("pub const STATIC_MOUNTS: &[(&str, &str, bool, u64)] = &[\n");
        for s in &ir.statics {
            let _ = writeln!(
                out,
                "    ({}, {}, {}, {}),",
                rust_str(&s.mount),
                rust_str(&s.dir),
                s.digest,
                s.max_age.unwrap_or(0),
            );
        }
        out.push_str("];\n\n");
    }

    if !ir.serve_files.is_empty() {
        out.push_str("pub const SERVE_FILES: &[(&str, &str)] = &[\n");
        for sf in &ir.serve_files {
            let _ = writeln!(out, "    ({}, {}),", rust_str(&sf.path), rust_str(&sf.from));
        }
        out.push_str("];\n\n");
    }

    if !ir.cmd_fns.is_empty() {
        out.push_str("pub const CMD_FNS: &[(&str, &str)] = &[\n");
        for cmd in &ir.cmd_fns {
            let _ = writeln!(out, "    ({}, {}),", rust_str(&cmd.name), rust_str(&cmd.program));
        }
        out.push_str("];\n\n");
    }

    if !ir.embedded_files.is_empty() {
        for ef in &ir.embedded_files {
            let cname = embedded_file_const(&ef.as_name);
            let _ = writeln!(out, "#[allow(dead_code)]\npub const {cname}_PATH: &str = {};", rust_str(&ef.path));
            if !ef.binary {
                let body = ef.content.as_deref().unwrap_or("");
                let _ = writeln!(out, "#[allow(dead_code)]\npub const {cname}: &str = {};", rust_str(body));
            }
        }
        out.push('\n');
    }

    for h in &ir.path_helpers {
        if h.params.is_empty() {
            let _ = writeln!(out, "pub fn {}() -> &'static str {{ {} }}\n", h.fn_name, rust_str(&h.pattern));
        } else {
            let args: Vec<String> = h.params.iter().map(|p| format!("{p}: impl std::fmt::Display")).collect();
            let fmt_pat = axum_route_path(&h.pattern);
            let _ = writeln!(out, "pub fn {}({}) -> String {{ format!({}) }}\n", h.fn_name, args.join(", "), rust_str(&fmt_pat));
        }
    }

    for (idx, r) in ir.routes.iter().enumerate() {
        let h = crate::emit::auth_runtime::inject_route_auth_guard(ir, r, body::emit_route_handler(ir, idx, r));
        out.push_str(&h);
        out.push('\n');
    }

    if let Some(ref nf) = ir.not_found {
        out.push_str(&body::emit_not_found_handler(ir, nf));
        out.push('\n');
    }

    crate::propshaft::emit_static_handlers(ir, &mut out);

    for (idx, sf) in ir.serve_files.iter().enumerate() {
        let embedded_match = ir
            .embedded_files
            .iter()
            .find(|ef| ef.path == sf.from && !ef.binary && ef.content.is_some());
        let _ = writeln!(out, "pub async fn serve_file_{idx}() -> axum::response::Response {{");
        if let Some(ef) = embedded_match {
            let cname = embedded_file_const(&ef.as_name);
            out.push_str("    (\n");
            out.push_str("        axum::http::StatusCode::OK,\n");
            out.push_str("        [(axum::http::header::CONTENT_TYPE, \"text/plain; charset=utf-8\")],\n");
            let _ = writeln!(out, "        {cname},");
            out.push_str("    )\n");
            out.push_str("        .into_response()\n");
        } else {
            let _ = writeln!(out, "    match std::fs::read({}) {{", rust_str(&sf.from));
            out.push_str("        Ok(bytes) => (\n");
            out.push_str("            axum::http::StatusCode::OK,\n");
            out.push_str("            [(axum::http::header::CONTENT_TYPE, \"text/plain; charset=utf-8\")],\n");
            out.push_str("            bytes,\n");
            out.push_str("        )\n");
            out.push_str("            .into_response(),\n");
            out.push_str("        Err(_) => axum::http::StatusCode::NOT_FOUND.into_response(),\n");
            out.push_str("    }\n");
        }
        out.push_str("}\n\n");
    }

    for (idx, ch) in ir.t7c.channels.iter().enumerate() {
        let cparams: Vec<String> = ch
            .path
            .split('/')
            .filter_map(|s| s.strip_prefix(':').or_else(|| s.strip_prefix('{').and_then(|x| x.strip_suffix('}'))).filter(|p| !p.is_empty()).map(String::from))
            .collect();
        let mut args = Vec::new();
        if cparams.len() == 1 {
            args.push(format!("axum::extract::Path(path_{}): axum::extract::Path<String>", cparams[0]));
        } else if cparams.len() > 1 {
            let names: Vec<String> = cparams.iter().map(|p| format!("path_{p}")).collect();
            let tys = vec!["String"; cparams.len()].join(", ");
            args.push(format!("axum::extract::Path(({})): axum::extract::Path<({tys})>", names.join(", ")));
        }
        args.push("headers: axum::http::HeaderMap".to_string());
        let _ = writeln!(out, "pub async fn handle_channel_{idx}({}) -> axum::response::Response {{", args.join(", "));
        if ch.auth_guard.is_protected() {
            out.push_str(&emit_t7c_auth_guard(ir, &ch.auth_guard, &format!("GET {}", ch.path)));
        }
        let topic = match ch.topic_param.as_deref() {
            Some(p) if cparams.iter().any(|x| x == p) => format!("path_{p}.clone()"),
            _ => format!("String::from({})", rust_str(ch.topic())),
        };
        out.push_str("    let last_event_id = headers.get(\"last-event-id\").and_then(|v| v.to_str().ok());\n");
        let _ = writeln!(
            out,
            "    crate::routes::channels().sse_response({}, &({topic}), {}, crate::realtime::channel_keep_alive_secs({}), last_event_id).into_response()",
            rust_str(&ch.name), ch.buffer, rust_str(&ch.name),
        );
        out.push_str("}\n\n");
    }
    for (idx, wh) in ir.t7c.inbound_webhooks.iter().enumerate() {
        let _ = writeln!(out, "pub async fn handle_webhook_{idx}(headers: axum::http::HeaderMap, raw_body: axum::body::Bytes) -> axum::response::Response {{");
        let _ = writeln!(
            out,
            "    let _verified_ts = match crate::webhooks::verify_inbound_request({}, {}, {}, {}, {}, &headers, &raw_body, webhook_replay_guard()) {{",
            rust_str(&wh.name), rust_str(&wh.secret_env), rust_str(&wh.signature_header),
            rust_str(&wh.timestamp_header), wh.tolerance_secs,
        );
        out.push_str("        Ok(ts) => ts,\n        Err((status, msg)) => return (status, msg).into_response(),\n    };\n");
        match wh.body.as_deref() {
            Some(src) => out.push_str(&crate::emit::body_t7c::emit_webhook_body(ir, src)),
            None => {
                let _ = writeln!(out, "    IntoResponse::into_response((axum::http::StatusCode::OK, axum::Json(serde_json::json!({{ \"ok\": true, \"webhook\": {} }}))))", rust_str(&wh.name));
            }
        }
        out.push_str("}\n\n");
    }
    if ir.has_channels() {
        out.push_str("static T7C_CHANNELS: std::sync::OnceLock<crate::realtime::ChannelHub> = std::sync::OnceLock::new();\n");
        out.push_str("pub fn channels() -> &'static crate::realtime::ChannelHub { T7C_CHANNELS.get_or_init(crate::realtime::ChannelHub::new) }\n\n");
    }
    if ir.has_inbound_webhooks() {
        out.push_str("static T7C_WEBHOOK_REPLAY: std::sync::OnceLock<crate::webhooks::ReplayGuard> = std::sync::OnceLock::new();\n");
        out.push_str("pub fn webhook_replay_guard() -> &'static crate::webhooks::ReplayGuard { T7C_WEBHOOK_REPLAY.get_or_init(crate::webhooks::ReplayGuard::new) }\n\n");
    }
    if ir.has_web_push() {
        out.push_str("pub fn web_push_client() -> Result<crate::web_push::WebPushClient, String> { crate::web_push::WebPushClient::from_env() }\n\n");
    }
    if ir.has_jobs() {
        out.push_str("static T6_JOB_STORE: std::sync::OnceLock<crate::jobs::DurableJobStore> = std::sync::OnceLock::new();\n");
        out.push_str("static T6_MAIL_INBOX: std::sync::OnceLock<crate::jobs::SharedMailInbox> = std::sync::OnceLock::new();\n\n");
        out.push_str("pub fn init_job_store(store: crate::jobs::DurableJobStore) { let _ = T6_JOB_STORE.set(store); }\n");
        out.push_str("pub fn init_mail_inbox(inbox: crate::jobs::SharedMailInbox) { let _ = T6_MAIL_INBOX.set(inbox); }\n");
        out.push_str("pub fn mail_inbox() -> &'static crate::jobs::SharedMailInbox { T6_MAIL_INBOX.get_or_init(crate::jobs::SharedMailInbox::new) }\n");
        match ir.jobs.backend {
            r2r_jobs::JobsBackend::Memory => out.push_str("pub fn job_store() -> &'static crate::jobs::DurableJobStore { T6_JOB_STORE.get_or_init(crate::jobs::DurableJobStore::new) }\n\n"),
            r2r_jobs::JobsBackend::Sqlite => out.push_str("pub fn job_store() -> &'static crate::jobs::DurableJobStore { T6_JOB_STORE.get_or_init(|| { let s = crate::jobs::DurableJobStore::open(\":memory:\").expect(\"job store\"); let _ = s.init_schema(); s }) }\n\n"),
            r2r_jobs::JobsBackend::Mysql => out.push_str("pub fn job_store() -> &'static crate::jobs::DurableJobStore { T6_JOB_STORE.get().expect(\"routes::init_job_store must be called at startup\") }\n\n"),
            r2r_jobs::JobsBackend::Postgres => out.push_str("pub fn job_store() -> &'static crate::jobs::DurableJobStore { T6_JOB_STORE.get().expect(\"routes::init_job_store must be called at startup\") }\n\n"),
        }
    }

    if ir.sql.database.is_some() {
        out.push_str("pub fn router(db: std::sync::Arc<crate::db::DbHandle>) -> Router {\n");
        out.push_str("    let app = Router::<std::sync::Arc<crate::db::DbHandle>>::new()\n");
    } else {
        out.push_str("pub fn router() -> Router {\n");
        out.push_str("    let app = Router::new()\n");
    }
    let mut registered: std::collections::BTreeSet<(crate::ir::HttpMethod, String)> = ir
        .routes
        .iter()
        .map(|r| (r.method, axum_route_path(&r.path)))
        .collect();
    for (idx, r) in ir.routes.iter().enumerate() {
        let hname = r.handler_name(idx);
        let axum_path = axum_route_path(&r.path);
        let _ = writeln!(
            out,
            "        .route({}, routing::{}({hname}))",
            rust_str(&axum_path),
            r.method.as_axum_fn(),
        );
        let last_seg = r.path.rsplit('/').next().unwrap_or("");
        if ir.route_uses_format_ext(r)
            && r.path != "/"
            && !last_seg.is_empty()
            && !last_seg.starts_with(':')
            && !last_seg.starts_with('*')
            && !last_seg.starts_with('{')
            && !last_seg.contains(':')
            && !last_seg.contains('.')
        {
            for ext in [".json", ".html", ".txt"] {
                let alias = format!("{axum_path}{ext}");
                if registered.insert((r.method, alias.clone())) {
                    let _ = writeln!(
                        out,
                        "        .route({}, routing::{}({hname}))",
                        rust_str(&alias),
                        r.method.as_axum_fn(),
                    );
                }
            }
        }
    }
    for (idx, spec) in ir.statics.iter().enumerate() {
        let prefix = spec.mount.trim_end_matches('/');
        let pat = format!("{prefix}/{{*path}}");
        let _ = writeln!(out, "        .route({}, routing::get(serve_static_{idx}))", rust_str(&pat));
    }
    for (idx, sf) in ir.serve_files.iter().enumerate() {
        let _ = writeln!(out, "        .route({}, routing::get(serve_file_{idx}))", rust_str(&sf.path));
    }
    for (idx, ch) in ir.t7c.channels.iter().enumerate() {
        let _ = writeln!(out, "        .route({}, routing::get(handle_channel_{idx}))", rust_str(&axum_route_path(&ch.path)));
    }
    for (idx, wh) in ir.t7c.inbound_webhooks.iter().enumerate() {
        let _ = writeln!(out, "        .route({}, routing::post(handle_webhook_{idx}))", rust_str(&axum_route_path(&wh.path)));
    }
    if let Some(ref oauth) = ir.auth.as_ref().and_then(|a| a.oauth2.as_ref()) {
        out.push_str("        .route(\"/.well-known/oauth-protected-resource\", routing::get(crate::auth::oauth_protected_resource_metadata))\n");
        out.push_str("        .route(\"/.well-known/oauth-authorization-server\", routing::get(crate::auth::oauth_authorization_server_metadata))\n");
        let _ = writeln!(out, "        .route({}, routing::get(crate::auth::oauth_authorize))", rust_str(&oauth.authorize_path));
        let _ = writeln!(out, "        .route({}, routing::post(crate::auth::oauth_token))", rust_str(&oauth.token_path));
    }
    if let Some(ref cable) = ir.cable {
        let _ = writeln!(
            out,
            "        .route({}, routing::get(crate::cable::cable_upgrade))",
            rust_str(&axum_route_path(&cable.path)),
        );
    }
    if ir.proxy_fallback.is_some() {
        out.push_str("        .fallback(proxy_fallback::handle_proxy_fallback)\n");
    }
    if ir.not_found.is_some() {
        out.push_str("        .fallback(handle_not_found)\n");
    }
    if ir.sql.database.is_some() {
        out.push_str("        .with_state(db);\n");
    } else {
        out.push_str("    ;\n");
    }
    out.push_str("    app\n");
    out.push_str("}\n");
    out
}
