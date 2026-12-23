#[path = "params.rs"]
mod params;

use crate::emit::body::{self, embedded_file_const};
use crate::ir::AxumIr;
use r2r_core::type_defs::{emit_newtype_rust, emit_tagged_enum_rust};
use std::fmt::Write as _;

pub(super) fn rust_str(s: &str) -> String {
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

fn emit_redirect_handler(idx: usize, r: &crate::ir::RouteSpec, redir: &crate::ir_routing::RedirectRouteSpec) -> String {
    let hname = r.handler_name(idx);
    let path_params = extract_route_path_params(&r.path);
    let mut fmt = String::new();
    let mut fmt_args = Vec::new();
    let mut used = std::collections::BTreeSet::new();
    let mut rest = redir.target.as_str();
    while let Some(i) = rest.find("%{") {
        for ch in rest[..i].chars() { match ch { '{' => fmt.push_str("{{"), '}' => fmt.push_str("}}"), c => fmt.push(c) } }
        if let Some(end) = rest[i + 2..].find('}') {
            let pname = &rest[i + 2..i + 2 + end];
            fmt.push_str("{}");
            fmt_args.push(format!("path_{pname}"));
            used.insert(pname.to_string());
            rest = &rest[i + 2 + end + 1..];
        } else { fmt.push_str("%{"); rest = &rest[i + 2..]; }
    }
    for ch in rest.chars() { match ch { '{' => fmt.push_str("{{"), '}' => fmt.push_str("}}"), c => fmt.push(c) } }
    let sig = if used.is_empty() || path_params.is_empty() { String::new() } else if path_params.len() == 1 {
        format!("axum::extract::Path(path_{}): axum::extract::Path<String>", path_params[0])
    } else {
        let names: Vec<String> = path_params.iter().map(|p| if used.contains(p) { format!("path_{p}") } else { format!("_path_{p}") }).collect();
        let tys = vec!["String"; path_params.len()].join(", ");
        format!("axum::extract::Path(({})): axum::extract::Path<({tys})>", names.join(", "))
    };
    let target_expr = if fmt_args.is_empty() { rust_str(&redir.target) } else { format!("format!({}, {})", rust_str(&fmt), fmt_args.join(", ")) };
    format!("pub async fn {hname}({sig}) -> axum::response::Response {{\n    (axum::http::StatusCode::from_u16({}).unwrap_or(axum::http::StatusCode::MOVED_PERMANENTLY), [(axum::http::header::LOCATION, {target_expr})]).into_response()\n}}\n", redir.status)
}

fn emit_constraint_guard_fn(idx: usize, r: &crate::ir::RouteSpec, spec: &crate::ir_routing::RouteConstraintSpec, has_fmt_ext: bool) -> String {
    let mut out = format!("async fn constraint_guard_{idx}(req: axum::extract::Request, next: axum::middleware::Next) -> axum::response::Response {{\n");
    if spec.host.is_some() || spec.subdomain.is_some() {
        out.push_str("    let __rh = req.headers().get(axum::http::header::HOST).and_then(|v| v.to_str().ok()).or_else(|| req.uri().host()).unwrap_or(\"\");\n");
        out.push_str("    let __host = if __rh.starts_with('[') { __rh.split_once(']').map(|(h, _)| &__rh[..=h.len()]).unwrap_or(__rh) } else { __rh.split(':').next().unwrap_or(__rh) };\n");
    }
    if let Some(ref hspec) = spec.host {
        if crate::ir_routing::RouteConstraintSpec::is_regex_spec(hspec) {
            let pat = &hspec[1..hspec.len() - 1];
            let _ = writeln!(out, "    static RE_HOST_{idx}: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();");
            let _ = writeln!(out, "    if !RE_HOST_{idx}.get_or_init(|| regex::Regex::new({}).expect(\"host regex\")).is_match(__host) {{ return axum::http::StatusCode::NOT_FOUND.into_response(); }}", rust_str(pat));
        } else {
            let _ = writeln!(out, "    if !__host.eq_ignore_ascii_case({}) {{ return axum::http::StatusCode::NOT_FOUND.into_response(); }}", rust_str(hspec));
        }
    }
    if let Some(ref sspec) = spec.subdomain {
        out.push_str("    let __sub = if __host.is_empty() || __host.starts_with('[') || __host.split('.').all(|p| p.parse::<u8>().is_ok()) { String::new() } else { let ps: Vec<&str> = __host.split('.').collect(); if ps.len() >= 2 && ps.last().is_some_and(|l| l.eq_ignore_ascii_case(\"localhost\")) { ps[..ps.len() - 1].join(\".\") } else if ps.len() >= 3 { ps[..ps.len() - 2].join(\".\") } else { String::new() } };\n");
        if crate::ir_routing::RouteConstraintSpec::is_regex_spec(sspec) {
            let pat = &sspec[1..sspec.len() - 1];
            let _ = writeln!(out, "    static RE_SUB_{idx}: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();");
            let _ = writeln!(out, "    if !RE_SUB_{idx}.get_or_init(|| regex::Regex::new({}).expect(\"subdomain regex\")).is_match(&__sub) {{ return axum::http::StatusCode::NOT_FOUND.into_response(); }}", rust_str(pat));
        } else {
            let _ = writeln!(out, "    if !__sub.eq_ignore_ascii_case({}) {{ return axum::http::StatusCode::NOT_FOUND.into_response(); }}", rust_str(sspec));
        }
    }
    for (hi, (hn, hv)) in spec.headers.iter().enumerate() {
        let _ = writeln!(out, "    let Some(__hv_{hi}) = req.headers().get({}).and_then(|v| v.to_str().ok()) else {{ return axum::http::StatusCode::NOT_FOUND.into_response(); }};", rust_str(hn));
        if crate::ir_routing::RouteConstraintSpec::is_regex_spec(hv) {
            let pat = &hv[1..hv.len() - 1];
            let _ = writeln!(out, "    static RE_HDR_{idx}_{hi}: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();");
            let _ = writeln!(out, "    if !RE_HDR_{idx}_{hi}.get_or_init(|| regex::Regex::new({}).expect(\"header regex\")).is_match(__hv_{hi}) {{ return axum::http::StatusCode::NOT_FOUND.into_response(); }}", rust_str(pat));
        } else {
            let _ = writeln!(out, "    if __hv_{hi} != {} {{ return axum::http::StatusCode::NOT_FOUND.into_response(); }}", rust_str(hv));
        }
    }
    if !spec.segments.is_empty() {
        out.push_str("    let __segs: Vec<&str> = req.uri().path().trim_start_matches('/').split('/').collect();\n");
        let rsegs: Vec<&str> = r.path.trim_start_matches('/').split('/').collect();
        for (si, seg) in rsegs.iter().enumerate() {
            let (pre, pname_opt) = if let Some(p) = seg.strip_prefix(':').or_else(|| seg.strip_prefix('{').and_then(|s| s.strip_suffix('}'))) { ("", Some(p)) } else if let Some((pr, p)) = split_prefix_param(seg) { (pr, Some(p)) } else { ("", None) };
            let Some(pname) = pname_opt else { continue; };
            let Some(pat) = spec.segments.get(pname) else { continue; };
            let _ = writeln!(out, "    let mut __sv_{si} = __segs.get({si}).copied().unwrap_or(\"\");");
            if !pre.is_empty() { let _ = writeln!(out, "    __sv_{si} = __sv_{si}.strip_prefix({}).unwrap_or(__sv_{si});", rust_str(pre)); }
            if has_fmt_ext && si + 1 == rsegs.len() {
                let _ = writeln!(out, "    for __ext in [\".json\", \".html\", \".txt\", \".xml\"] {{ if let Some(s) = __sv_{si}.strip_suffix(__ext) {{ __sv_{si} = s; break; }} }}");
            }
            let anchored = format!("\\A(?:{pat})\\z");
            let _ = writeln!(out, "    static RE_SEG_{idx}_{si}: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();");
            let _ = writeln!(out, "    if !RE_SEG_{idx}_{si}.get_or_init(|| regex::Regex::new({}).expect(\"segment regex\")).is_match(__sv_{si}) {{ return axum::http::StatusCode::NOT_FOUND.into_response(); }}", rust_str(&anchored));
        }
    }
    out.push_str("    next.run(req).await\n}\n");
    out
}

/// Emit `src/routes.rs` with typed params, Lang-2 types, static/file descriptors, and `router()`.
pub fn emit_routes_rs(ir: &AxumIr) -> String {
    let mut header = String::new();
    let _ = writeln!(header, "// Generated by r2r-axum for `{}`.", ir.name);
    header.push_str("#![allow(dead_code)]\n\n");
    let mut out = String::new();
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
             \x20       bytes::BufMut::put_u8(self, byte);\n\
             \x20   }\n\
             }\n\n",
        );
        if ir.has_views() && !ir.cp5c.routing.api_only {
            out.push_str(
                "impl crate::views::HtmlByteSink for bytes::BytesMut {\n\
                 \x20   #[inline]\n\
                 \x20   fn push_bytes(&mut self, bytes: &[u8]) {\n\
                 \x20       self.extend_from_slice(bytes);\n\
                 \x20   }\n\
                 \x20   #[inline]\n\
                 \x20   fn push_byte(&mut self, byte: u8) {\n\
                 \x20       bytes::BufMut::put_u8(self, byte);\n\
                 \x20   }\n\
                 }\n\n\
                 const DEC_DIGITS_LUT: &[u8; 200] = b\"\
                 0001020304050607080910111213141516171819\
                 2021222324252627282930313233343536373839\
                 4041424344454647484950515253545556575859\
                 6061626364656667686970717273747576777879\
                 8081828384858687888990919293949596979899\";\n\
                 #[inline]\n\
                 fn fmt_i64_stack(v: i64, buf: &mut [u8; 24]) -> &str {\n\
                 \x20   let mut n = v.unsigned_abs();\n\
                 \x20   let mut pos = buf.len();\n\
                 \x20   while n >= 100 {\n\
                 \x20       let d = ((n % 100) * 2) as usize;\n\
                 \x20       n /= 100;\n\
                 \x20       pos -= 2;\n\
                 \x20       buf[pos..pos + 2].copy_from_slice(&DEC_DIGITS_LUT[d..d + 2]);\n\
                 \x20   }\n\
                 \x20   if n < 10 {\n\
                 \x20       pos -= 1;\n\
                 \x20       buf[pos] = b'0' + n as u8;\n\
                 \x20   } else {\n\
                 \x20       let d = (n * 2) as usize;\n\
                 \x20       pos -= 2;\n\
                 \x20       buf[pos..pos + 2].copy_from_slice(&DEC_DIGITS_LUT[d..d + 2]);\n\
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
        params::emit_params_struct(&mut out, p);
        params::emit_split_params_structs(&mut out, p);
    }

    out.push_str("#[derive(Debug, Clone, Copy, PartialEq, Eq)]\npub struct RouteDescriptor { pub method: &'static str, pub path: &'static str, pub params: Option<&'static str>, pub description: &'static str }\n\npub const ROUTE_TABLE: &[RouteDescriptor] = &[\n");
    for r in &ir.routes {
        let params_lit = r.params.as_deref().map(|p| format!("Some({})", rust_str(p))).unwrap_or_else(|| "None".to_string());
        let _ = writeln!(out, "    RouteDescriptor {{ method: {}, path: {}, params: {params_lit}, description: {} }},", rust_str(r.method.as_upper()), rust_str(&r.path), rust_str(r.description.as_deref().unwrap_or("")));
    }
    out.push_str("];\n\n");

    if !ir.statics.is_empty() {
        out.push_str("pub const STATIC_MOUNTS: &[(&str, &str, bool, u64)] = &[\n");
        for s in &ir.statics { let _ = writeln!(out, "    ({}, {}, {}, {}),", rust_str(&s.mount), rust_str(&s.dir), s.digest, s.max_age.unwrap_or(0)); }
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
            let resolved_disk = ef.path.as_str();
            let _ = writeln!(out, "#[allow(dead_code)]\npub const {cname}_PATH: &str = {};", rust_str(resolved_disk));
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
        let rkey = crate::ir_cp5c::Cp5cConfig::route_key(r.method, &r.path);
        let raw_h = if let Some(redir) = ir.cp5c.routing.redirects.get(&rkey) { emit_redirect_handler(idx, r, redir) } else { body::emit_route_handler(ir, idx, r) };
        let h = crate::emit::auth_runtime::inject_route_auth_guard(ir, r, raw_h);
        out.push_str(&h);
        out.push('\n');
        if let Some(c) = ir.cp5c.routing.route_constraints.get(&rkey) { out.push_str(&emit_constraint_guard_fn(idx, r, c, ir.route_uses_format_ext(r))); out.push('\n'); }
    }

    if let Some(ref nf) = ir.not_found {
        out.push_str(&body::emit_not_found_handler(ir, nf));
        out.push('\n');
    }

    crate::propshaft::emit_static_handlers(ir, &mut out);

    for (idx, sf) in ir.serve_files.iter().enumerate() {
        let embedded_match = ir.embedded_files.iter().find(|ef| ef.path == sf.from && !ef.binary && ef.content.is_some());
        let _ = writeln!(out, "pub async fn serve_file_{idx}() -> axum::response::Response {{");
        let sf_ct = if sf.from.ends_with(".html") { "text/html" } else { "text/plain; charset=utf-8" };
        let lm_line = format!("    let lm = static_format_http_date(std::fs::metadata({}).and_then(|m| m.modified()).unwrap_or(std::time::SystemTime::UNIX_EPOCH));", rust_str(&sf.from));
        let cc = format!("max-age={}, public", sf.max_age.unwrap_or(2_592_000));
        let hdrs = format!("[(axum::http::header::CONTENT_TYPE, {}), (axum::http::header::CACHE_CONTROL, {}), (axum::http::header::LAST_MODIFIED, lm.as_str())]", rust_str(sf_ct), rust_str(&cc));
        if let Some(ef) = embedded_match {
            let cname = embedded_file_const(&ef.as_name);
            let _ = writeln!(out, "{lm_line}\n    (axum::http::StatusCode::OK, {hdrs}, {cname}).into_response()");
        } else {
            let _ = writeln!(out, "    match std::fs::read({}) {{\n        Ok(bytes) => {{\n        {lm_line}\n            (axum::http::StatusCode::OK, {hdrs}, bytes).into_response()\n        }}\n        Err(_) => axum::http::StatusCode::NOT_FOUND.into_response(),\n    }}", rust_str(&sf.from));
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
        let rkey = crate::ir_cp5c::Cp5cConfig::route_key(r.method, &r.path);
        let mrouter = if ir.cp5c.routing.route_constraints.contains_key(&rkey) {
            format!("routing::{}({hname}).route_layer(axum::middleware::from_fn(constraint_guard_{idx}))", r.method.as_axum_fn())
        } else { format!("routing::{}({hname})", r.method.as_axum_fn()) };
        let _ = writeln!(out, "        .route({}, {mrouter})", rust_str(&axum_path));
        let last_seg = r.path.rsplit('/').next().unwrap_or("");
        if ir.route_uses_format_ext(r) && r.path != "/" && !last_seg.is_empty() && !last_seg.starts_with(':') && !last_seg.starts_with('*') && !last_seg.starts_with('{') && !last_seg.contains(':') && !last_seg.contains('.') {
            for ext in [".json", ".html", ".txt", ".xml"] {
                let alias = format!("{axum_path}{ext}");
                if registered.insert((r.method, alias.clone())) { let _ = writeln!(out, "        .route({}, {mrouter})", rust_str(&alias)); }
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
    crate::emit::cp5c_runtime::emit_router_middleware(ir, &mut out);
    out.push_str("    app\n");
    out.push_str("}\n");
    if out.contains(".into_response()")
        || out.replace("axum::response::IntoResponse::", "").contains("IntoResponse::")
    {
        header.push_str("use axum::response::IntoResponse;\n");
    }
    header.push_str(&out);
    header
}
