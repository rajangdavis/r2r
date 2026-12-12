//! Deterministic Tier-0 Web, HTML, and MCP simulation host extensions for [`SimHost`].

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::cap::CapabilityDecl;
use crate::eval::EvalConfig;
use crate::eval_ops::{EvalError, IrValue};
use crate::module::IrModule;
use crate::sim::{eval_fn_with_host, SimHost};
use crate::types::IrType;

pub const CAP_HTTP_PARAM: &str = "http::param";
pub const CAP_HTTP_QUERY: &str = "http::query";
pub const CAP_HTTP_HEADER: &str = "http::header";
pub const CAP_HTTP_METHOD: &str = "http::method";
pub const CAP_HTTP_PATH: &str = "http::path";
pub const CAP_HTTP_BODY: &str = "http::body";
pub const CAP_HTTP_AUTH_AUTHENTICATED: &str = "http::auth_authenticated";
pub const CAP_HTTP_AUTH_HAS_ROLE: &str = "http::auth_has_role";
pub const CAP_HTTP_AUTH_HAS_SCOPE_BIT: &str = "http::auth_has_scope_bit";
pub const CAP_HTTP_AUTH_IN_PACK: &str = "http::auth_in_pack";
pub const CAP_HTTP_RESPOND: &str = "http::respond";
pub const CAP_HTTP_REDIRECT: &str = "http::redirect";
pub const CAP_HTTP_FILE_TEXT: &str = "http::file_text";
pub const CAP_HTML_ESCAPE: &str = "html::escape";
pub const CAP_HTML_RENDER: &str = "html::render";
pub const CAP_HTML_CONCAT: &str = "html::concat";
pub const CAP_HTML_ASSET_PATH: &str = "html::asset_path";
pub const CAP_HTML_TRANSLATE: &str = "html::translate";
pub const CAP_HTML_CSRF_TOKEN: &str = "html::csrf_token";
pub const CAP_MCP_RESPOND: &str = "mcp::respond";
pub const CAP_MCP_ERROR: &str = "mcp::error";

/// Authenticated principal attached to a simulated HTTP or MCP invocation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SimPrincipal {
    pub subject: String,
    pub role: String,
    pub scope_mask: u64,
    pub pack: Option<String>,
}

impl SimPrincipal {
    pub fn new(subject: impl Into<String>, role: impl Into<String>, scope_mask: u64, pack: Option<String>) -> Self {
        Self { subject: subject.into(), role: role.into(), scope_mask, pack }
    }
}

/// Deterministic simulated HTTP request envelope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SimRequest {
    pub method: String,
    pub path: String,
    pub params: BTreeMap<String, String>,
    pub query: BTreeMap<String, String>,
    pub headers: BTreeMap<String, String>,
    pub body: String,
    pub principal: Option<SimPrincipal>,
}

impl SimRequest {
    pub fn new(method: impl Into<String>, path: impl Into<String>) -> Self {
        Self {
            method: method.into(), path: path.into(),
            params: BTreeMap::new(), query: BTreeMap::new(), headers: BTreeMap::new(),
            body: String::new(), principal: None,
        }
    }
    pub fn get(path: impl Into<String>) -> Self { Self::new("GET", path) }
    pub fn post(path: impl Into<String>, body: impl Into<String>) -> Self {
        let mut req = Self::new("POST", path);
        req.body = body.into();
        req
    }
    pub fn with_param(mut self, k: impl Into<String>, v: impl Into<String>) -> Self { self.params.insert(k.into(), v.into()); self }
    pub fn with_query(mut self, k: impl Into<String>, v: impl Into<String>) -> Self { self.query.insert(k.into(), v.into()); self }
    pub fn with_header(mut self, k: impl Into<String>, v: impl Into<String>) -> Self { self.headers.insert(k.into(), v.into()); self }
    pub fn with_principal(mut self, p: SimPrincipal) -> Self { self.principal = Some(p); self }
}

/// Deterministic simulated HTTP response envelope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SimResponse {
    pub status: u16,
    pub content_type: String,
    pub headers: BTreeMap<String, String>,
    pub body: String,
}

impl SimResponse {
    pub fn ok_html(body: impl Into<String>) -> Self { Self::status(200, "text/html; charset=utf-8", body) }
    pub fn ok_text(body: impl Into<String>) -> Self { Self::status(200, "text/plain; charset=utf-8", body) }
    pub fn ok_json(body: impl Into<String>) -> Self { Self::status(200, "application/json", body) }
    pub fn not_found(body: impl Into<String>) -> Self { Self::status(404, "text/plain; charset=utf-8", body) }
    pub fn status(status: u16, content_type: impl Into<String>, body: impl Into<String>) -> Self {
        Self { status, content_type: content_type.into(), headers: BTreeMap::new(), body: body.into() }
    }
    pub fn redirect(status: u16, location: impl Into<String>) -> Self {
        let mut headers = BTreeMap::new();
        headers.insert("location".to_string(), location.into());
        Self { status, content_type: "text/plain; charset=utf-8".to_string(), headers, body: String::new() }
    }
    pub fn html_doc(&self) -> SimHtmlDoc { SimHtmlDoc { html: self.body.clone() } }
}

/// Lightweight pure-Rust HTML document wrapper with structural assertion helpers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SimHtmlDoc {
    pub html: String,
}

impl SimHtmlDoc {
    pub fn new(html: impl Into<String>) -> Self { Self { html: html.into() } }

    /// Returns true if `needle` appears in the visible text (HTML tags stripped, entities decoded).
    pub fn contains_text(&self, needle: &str) -> bool {
        unescape_html_entities(&strip_html_tags(&self.html)).contains(needle)
    }

    /// Returns true if an opening tag `<tag ...>` appears (ASCII case-insensitive).
    pub fn has_tag(&self, tag: &str) -> bool {
        if tag.is_empty() { return false; }
        let mut pos = 0usize;
        while let Some((inner, next)) = next_tag_slice(&self.html, pos) {
            pos = next;
            let trimmed = inner.trim_start();
            if trimmed.starts_with('/') || trimmed.starts_with('!') || trimmed.starts_with('?') { continue; }
            let name = trimmed.split(|c: char| c.is_ascii_whitespace() || c == '/').next().unwrap_or("");
            if name.eq_ignore_ascii_case(tag) { return true; }
        }
        false
    }

    /// Returns true if any opening tag contains `attr="value"` (quoted or unquoted, case-insensitive attr name).
    pub fn has_attr(&self, attr: &str, value: &str) -> bool {
        if attr.is_empty() { return false; }
        let mut pos = 0usize;
        while let Some((inner, next)) = next_tag_slice(&self.html, pos) {
            pos = next;
            let trimmed = inner.trim();
            if trimmed.starts_with('/') || trimmed.starts_with('!') || trimmed.starts_with('?') { continue; }
            let Some(ws_idx) = trimmed.find(|c: char| c.is_ascii_whitespace()) else { continue };
            let mut rest = trimmed[ws_idx..].trim_start();
            while !rest.is_empty() && !rest.starts_with('/') {
                let key_end = rest.find(|c: char| c.is_ascii_whitespace() || c == '=' || c == '/').unwrap_or(rest.len());
                let key = &rest[..key_end];
                rest = rest[key_end..].trim_start();
                let (raw_val, after) = if let Some(after_eq) = rest.strip_prefix('=') {
                    let after_eq = after_eq.trim_start();
                    if let Some(q) = after_eq.chars().next().filter(|c| *c == '"' || *c == '\'') {
                        let body = &after_eq[1..];
                        match body.find(q) {
                            Some(end) => (&body[..end], body[end + 1..].trim_start()),
                            None => (body, ""),
                        }
                    } else {
                        let end = after_eq.find(|c: char| c.is_ascii_whitespace() || c == '/').unwrap_or(after_eq.len());
                        (&after_eq[..end], after_eq[end..].trim_start())
                    }
                } else { ("", rest) };
                rest = after;
                if key.eq_ignore_ascii_case(attr) && (raw_val == value || unescape_html_entities(raw_val) == value) {
                    return true;
                }
            }
        }
        false
    }

    /// Extracts the decoded text inside the first `<title>...</title>` element, if present.
    pub fn title(&self) -> Option<String> {
        let lower = self.html.to_ascii_lowercase();
        let mut search_from = 0usize;
        while let Some(rel) = lower[search_from..].find("<title") {
            let after_name = search_from + rel + 6;
            if !matches!(lower.as_bytes().get(after_name), Some(b'>' | b' ' | b'\t' | b'\n' | b'\r')) {
                search_from = after_name;
                continue;
            }
            let gt_rel = lower[after_name..].find('>')?;
            let content_start = after_name + gt_rel + 1;
            let close_rel = lower[content_start..].find("</title")?;
            return Some(unescape_html_entities(&self.html[content_start..content_start + close_rel]).trim().to_string());
        }
        None
    }
}

/// Deterministic simulated MCP tool invocation outcome.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SimMcpResult {
    pub is_error: bool,
    pub text: String,
    pub code: Option<String>,
}

impl SimMcpResult {
    pub fn ok(text: impl Into<String>) -> Self { Self { is_error: false, text: text.into(), code: None } }
    pub fn err(code: impl Into<String>, text: impl Into<String>) -> Self {
        Self { is_error: true, text: text.into(), code: Some(code.into()) }
    }
}

/// Virtualized Web, HTML, and MCP state attached to [`SimHost`].
#[derive(Debug, Clone)]
pub struct SimWebContext {
    pub current_request: Option<SimRequest>,
    pub last_response: Option<SimResponse>,
    pub last_mcp_result: Option<SimMcpResult>,
    pub html_modules: BTreeMap<String, IrModule>,
    pub files: BTreeMap<String, String>,
    pub assets: BTreeMap<String, String>,
    pub locales: BTreeMap<String, BTreeMap<String, String>>,
    pub csrf_token: String,
}

impl Default for SimWebContext {
    fn default() -> Self { Self::new() }
}

impl SimWebContext {
    pub fn new() -> Self {
        Self {
            current_request: None, last_response: None, last_mcp_result: None,
            html_modules: BTreeMap::new(), files: BTreeMap::new(),
            assets: BTreeMap::new(), locales: BTreeMap::new(),
            csrf_token: "sim-csrf-token".to_string(),
        }
    }
    pub fn mount_html_module(&mut self, name: impl Into<String>, module: IrModule) { self.html_modules.insert(name.into(), module); }
    pub fn set_request(&mut self, req: SimRequest) { self.current_request = Some(req); }
    pub fn take_response(&mut self) -> Option<SimResponse> { self.last_response.take() }
    pub fn take_mcp_result(&mut self) -> Option<SimMcpResult> { self.last_mcp_result.take() }
    pub fn register_file(&mut self, path: impl Into<String>, content: impl Into<String>) { self.files.insert(path.into(), content.into()); }
    pub fn register_asset(&mut self, logical: impl Into<String>, resolved: impl Into<String>) { self.assets.insert(logical.into(), resolved.into()); }
    pub fn register_locale(&mut self, locale: impl Into<String>, key: impl Into<String>, template: impl Into<String>) {
        self.locales.entry(locale.into()).or_default().insert(key.into(), template.into());
    }
    pub fn html_escape(s: &str) -> String { html_escape(s) }
}

/// Exact HTML escaping (`&`, `<`, `>`, `"`, `'`) matching `r2r-html`.
pub fn html_escape(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = String::with_capacity(s.len());
    let mut last = 0usize;
    for (i, &b) in bytes.iter().enumerate() {
        let esc = match b {
            b'&' => "&amp;", b'<' => "&lt;", b'>' => "&gt;", b'"' => "&quot;", b'\'' => "&#x27;",
            _ => continue,
        };
        if last < i { out.push_str(&s[last..i]); }
        out.push_str(esc);
        last = i + 1;
    }
    if last < bytes.len() { out.push_str(&s[last..]); }
    out
}

/// Dispatches built-in `http::*`, `html::*`, and `mcp::*` capabilities on [`SimHost`].
pub(crate) fn invoke_web_cap(
    host: &mut SimHost,
    cap: &CapabilityDecl,
    args: &[IrValue],
    config: &EvalConfig,
) -> Option<Result<IrValue, EvalError>> {
    let id = cap.id.as_str();
    let res = match id {
        CAP_HTTP_PARAM => expect_str_arg(args, 0, id).map(|name| IrValue::Str(
            host.web.current_request.as_ref().and_then(|r| r.params.get(name).or_else(|| r.query.get(name))).cloned().unwrap_or_default()
        )),
        CAP_HTTP_QUERY => expect_str_arg(args, 0, id).map(|name| IrValue::Str(
            host.web.current_request.as_ref().and_then(|r| r.query.get(name)).cloned().unwrap_or_default()
        )),
        CAP_HTTP_HEADER => expect_str_arg(args, 0, id).map(|name| IrValue::Str(
            host.web.current_request.as_ref().and_then(|r| r.headers.iter().find(|(k, _)| k.eq_ignore_ascii_case(name)).map(|(_, v)| v)).cloned().unwrap_or_default()
        )),
        CAP_HTTP_METHOD => Ok(IrValue::Str(host.web.current_request.as_ref().map(|r| r.method.clone()).unwrap_or_default())),
        CAP_HTTP_PATH => Ok(IrValue::Str(host.web.current_request.as_ref().map(|r| r.path.clone()).unwrap_or_default())),
        CAP_HTTP_BODY => Ok(IrValue::Str(host.web.current_request.as_ref().map(|r| r.body.clone()).unwrap_or_default())),
        CAP_HTTP_AUTH_AUTHENTICATED => Ok(IrValue::Bool(
            host.web.current_request.as_ref().and_then(|r| r.principal.as_ref()).is_some()
        )),
        CAP_HTTP_AUTH_HAS_ROLE => expect_str_arg(args, 0, id).map(|role| IrValue::Bool(
            host.web.current_request.as_ref().and_then(|r| r.principal.as_ref()).is_some_and(|p| p.role == role)
        )),
        CAP_HTTP_AUTH_HAS_SCOPE_BIT => expect_u64_arg(args, 0, id).map(|bit| IrValue::Bool(
            bit < 64 && host.web.current_request.as_ref().and_then(|r| r.principal.as_ref()).is_some_and(|p| (p.scope_mask & (1u64 << bit)) != 0)
        )),
        CAP_HTTP_AUTH_IN_PACK => expect_str_arg(args, 0, id).map(|pack| IrValue::Bool(
            host.web.current_request.as_ref().and_then(|r| r.principal.as_ref()).and_then(|p| p.pack.as_deref()).is_some_and(|pk| pk == pack)
        )),
        CAP_HTTP_RESPOND => (|| {
            let status = expect_status_arg(args, 0, id)?;
            let ct = expect_str_arg(args, 1, id)?.to_string();
            let body = expect_str_arg(args, 2, id)?.to_string();
            host.web.last_response = Some(SimResponse::status(status, ct, body.clone()));
            Ok(IrValue::Str(body))
        })(),
        CAP_HTTP_REDIRECT => (|| {
            let status = expect_status_arg(args, 0, id)?;
            let loc = expect_str_arg(args, 1, id)?.to_string();
            host.web.last_response = Some(SimResponse::redirect(status, loc.clone()));
            Ok(IrValue::Str(loc))
        })(),
        CAP_HTTP_FILE_TEXT => expect_str_arg(args, 0, id).map(|p| IrValue::Str(host.web.files.get(p).cloned().unwrap_or_default())),
        CAP_HTML_ESCAPE => expect_str_arg(args, 0, id).map(|raw| IrValue::Str(html_escape(raw))),
        CAP_HTML_RENDER => invoke_html_render(host, args, config),
        CAP_HTML_CONCAT => {
            let mut out = String::new();
            for v in args {
                match v {
                    IrValue::Str(s) => out.push_str(s),
                    other => out.push_str(&other.to_string()),
                }
            }
            Ok(IrValue::Str(out))
        }
        CAP_HTML_ASSET_PATH => expect_str_arg(args, 0, id).map(|logical| IrValue::Str(
            host.web.assets.get(logical).cloned().unwrap_or_else(|| format!("/assets/{logical}"))
        )),
        CAP_HTML_TRANSLATE => (|| {
            let locale = expect_str_arg(args, 0, id)?;
            let key = expect_str_arg(args, 1, id)?;
            let val = host.web.locales.get(locale).and_then(|m| m.get(key))
                .or_else(|| host.web.locales.get("en").and_then(|m| m.get(key)))
                .cloned().unwrap_or_else(|| key.to_string());
            Ok(IrValue::Str(val))
        })(),
        CAP_HTML_CSRF_TOKEN => Ok(IrValue::Str(host.web.csrf_token.clone())),
        CAP_MCP_RESPOND => expect_str_arg(args, 0, id).map(|text| {
            let s = text.to_string();
            host.web.last_mcp_result = Some(SimMcpResult::ok(s.clone()));
            IrValue::Str(s)
        }),
        CAP_MCP_ERROR => (|| {
            let code = expect_str_arg(args, 0, id)?.to_string();
            let msg = expect_str_arg(args, 1, id)?.to_string();
            host.web.last_mcp_result = Some(SimMcpResult::err(code, msg.clone()));
            Ok(IrValue::Str(msg))
        })(),
        _ => return None,
    };
    Some(res)
}

fn invoke_html_render(host: &mut SimHost, args: &[IrValue], config: &EvalConfig) -> Result<IrValue, EvalError> {
    let view_name = expect_str_arg(args, 0, CAP_HTML_RENDER)?.to_string();
    let (target_mod, fn_name, param_count) = resolve_html_view(host, &view_name)
        .ok_or_else(|| EvalError::UnknownFunction(format!("render_{view_name}")))?;
    let call_args = if args.len() <= 1 {
        Vec::new()
    } else if args.len() == 2 && param_count != 1 {
        match &args[1] {
            IrValue::Array(items) if items.len() == param_count => items.clone(),
            _ => args[1..].to_vec(),
        }
    } else {
        args[1..].to_vec()
    };
    let res = eval_fn_with_host(&target_mod, &fn_name, call_args, config, host);
    let trace_args: Vec<String> = args.iter().map(ToString::to_string).collect();
    let outcome = match &res { Ok(v) => format!("ok:{v}"), Err(e) => format!("err:{e}") };
    host.record_event("html_render", &fn_name, trace_args, outcome, None);
    res
}

fn resolve_html_view(host: &SimHost, view_name: &str) -> Option<(IrModule, String, usize)> {
    let candidates = |raw: &str| -> Vec<String> {
        if raw.starts_with("render_") { return vec![raw.to_string()]; }
        let san: String = raw.chars().map(|c| match c { '/' | '-' | '.' => '_', other => other }).collect();
        let mut names = vec![format!("render_{raw}")];
        if san != raw { names.push(format!("render_{san}")); }
        names.push(raw.to_string());
        names
    };
    let find_in = |m: &IrModule, names: &[String]| -> Option<(IrModule, String, usize)> {
        names.iter().find_map(|cand| {
            m.functions.iter().find(|f| f.name == *cand).map(|f| (m.clone(), f.name.clone(), f.params.len()))
        })
    };
    if let Some((mod_key, raw_view)) = view_name.split_once("::") {
        let names = candidates(raw_view);
        if let Some(hit) = host.web.html_modules.get(mod_key).and_then(|m| find_in(m, &names)) { return Some(hit); }
        if let Some(hit) = host.direct_modules.get(mod_key).and_then(|m| find_in(m, &names)) { return Some(hit); }
    }
    let names = candidates(view_name);
    host.web.html_modules.values().find_map(|m| find_in(m, &names))
        .or_else(|| host.direct_modules.values().find_map(|m| find_in(m, &names)))
}

/// Evaluates a web route handler in `module` with a deterministic [`SimRequest`] and returns its [`SimResponse`].
pub fn run_web_request(
    module: &IrModule,
    host: &mut SimHost,
    fn_name: &str,
    req: SimRequest,
    config: &EvalConfig,
) -> Result<SimResponse, EvalError> {
    let (method, path) = (req.method.clone(), req.path.clone());
    let args = build_route_args(module, fn_name, &req);
    host.web.last_response = None;
    host.web.set_request(req);
    let eval_res = eval_fn_with_host(module, fn_name, args, config, host);
    host.web.current_request = None;
    let resp = match eval_res {
        Err(e) => {
            host.record_event("web_request", fn_name, vec![method, path], format!("err:{e}"), None);
            return Err(e);
        }
        Ok(val) => host.web.take_response().unwrap_or_else(|| match val {
            IrValue::Str(body) if body.trim_start().starts_with('<') => SimResponse::ok_html(body),
            IrValue::Str(body) => SimResponse::ok_text(body),
            other => SimResponse::ok_text(other.to_string()),
        }),
    };
    host.record_event("web_request", fn_name, vec![method, path], format!("status:{}", resp.status), None);
    Ok(resp)
}

/// Evaluates an MCP tool handler in `module` with optional [`SimPrincipal`] and returns its [`SimMcpResult`].
pub fn run_mcp_tool(
    module: &IrModule,
    host: &mut SimHost,
    fn_name: &str,
    args: Vec<IrValue>,
    principal: Option<SimPrincipal>,
    config: &EvalConfig,
) -> Result<SimMcpResult, EvalError> {
    let trace_args: Vec<String> = args.iter().map(ToString::to_string).collect();
    host.web.last_mcp_result = None;
    host.web.last_response = None;
    let mut req = SimRequest::new("MCP", format!("mcp://{fn_name}"));
    req.principal = principal;
    host.web.set_request(req);
    let eval_res = eval_fn_with_host(module, fn_name, args, config, host);
    host.web.current_request = None;
    let result = match eval_res {
        Err(e) => {
            host.record_event("mcp_tool", fn_name, trace_args, format!("err:{e}"), None);
            return Err(e);
        }
        Ok(val) => host.web.take_mcp_result().unwrap_or_else(|| match val {
            IrValue::Str(s) => SimMcpResult::ok(s),
            IrValue::Result(Ok(v)) => SimMcpResult::ok(ir_value_to_text(&v)),
            IrValue::Result(Err(e)) => SimMcpResult::err("tool_error", ir_value_to_text(&e)),
            other => SimMcpResult::ok(other.to_string()),
        }),
    };
    let status = if result.is_error { "err" } else { "ok" };
    host.record_event("mcp_tool", fn_name, trace_args, format!("{status}:{}", result.text), None);
    Ok(result)
}

fn build_route_args(module: &IrModule, fn_name: &str, req: &SimRequest) -> Vec<IrValue> {
    let Some(func) = module.functions.iter().find(|f| f.name == fn_name) else { return Vec::new(); };
    func.params.iter().map(|p| {
        let raw = req.params.get(&p.name).or_else(|| req.query.get(&p.name)).map(String::as_str).unwrap_or("");
        match p.ty {
            IrType::Bool => IrValue::Bool(raw == "true" || raw == "1"),
            IrType::U64 => IrValue::U64(raw.parse::<u64>().unwrap_or(0)),
            IrType::I64 => IrValue::I64(raw.parse::<i64>().unwrap_or(0)),
            IrType::U32 => IrValue::U32(raw.parse::<u32>().unwrap_or(0)),
            IrType::I32 => IrValue::I32(raw.parse::<i32>().unwrap_or(0)),
            _ => IrValue::Str(raw.to_string()),
        }
    }).collect()
}

fn ir_value_to_text(v: &IrValue) -> String {
    match v { IrValue::Str(s) => s.clone(), other => other.to_string() }
}

fn expect_str_arg<'a>(args: &'a [IrValue], idx: usize, cap_id: &str) -> Result<&'a str, EvalError> {
    match args.get(idx) {
        Some(IrValue::Str(s)) => Ok(s.as_str()),
        Some(other) => Err(EvalError::TypeMismatch(format!("{cap_id} expects str at arg {idx}, got {}", other.type_name()))),
        None => Err(EvalError::TypeMismatch(format!("{cap_id} missing arg at index {idx}"))),
    }
}

fn expect_u64_arg(args: &[IrValue], idx: usize, cap_id: &str) -> Result<u64, EvalError> {
    let val = args.get(idx).ok_or_else(|| EvalError::TypeMismatch(format!("{cap_id} missing arg at index {idx}")))?;
    let n = val.as_i128()?;
    u64::try_from(n).map_err(|_| EvalError::InvalidOperation(format!("{cap_id} expects non-negative u64 at arg {idx}, got {n}")))
}

fn expect_status_arg(args: &[IrValue], idx: usize, cap_id: &str) -> Result<u16, EvalError> {
    let n = expect_u64_arg(args, idx, cap_id)?;
    u16::try_from(n).map_err(|_| EvalError::InvalidOperation(format!("{cap_id}: status {n} out of u16 range")))
}

fn next_tag_slice(html: &str, from: usize) -> Option<(&str, usize)> {
    let lt_rel = html[from..].find('<')?;
    let start = from + lt_rel + 1;
    let bytes = html.as_bytes();
    let mut quote: Option<u8> = None;
    let mut i = start;
    while i < bytes.len() {
        let b = bytes[i];
        if let Some(q) = quote { if b == q { quote = None; } }
        else if b == b'"' || b == b'\'' { quote = Some(b); }
        else if b == b'>' { return Some((&html[start..i], i + 1)); }
        i += 1;
    }
    None
}

fn strip_html_tags(html: &str) -> String {
    let mut out = String::with_capacity(html.len());
    let mut pos = 0usize;
    while pos < html.len() {
        let Some(lt_rel) = html[pos..].find('<') else { out.push_str(&html[pos..]); break; };
        out.push_str(&html[pos..pos + lt_rel]);
        if let Some((_, next)) = next_tag_slice(html, pos + lt_rel) { pos = next; }
        else { out.push_str(&html[pos + lt_rel..]); break; }
    }
    out
}

fn unescape_html_entities(s: &str) -> String {
    s.replace("&quot;", "\"").replace("&#x27;", "'").replace("&#39;", "'")
        .replace("&lt;", "<").replace("&gt;", ">").replace("&amp;", "&")
}
