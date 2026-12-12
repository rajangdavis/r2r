#![forbid(unsafe_code)]

use crate::runtime::read_source_file;
use r2r_core::DomainRegistry;
use r2r_ir::{
    eval_fn_with_host, run_mcp_tool, run_web_request, validate_module, EvalConfig, FaultProfile,
    IrExpr, IrFn, IrLit, IrModule, IrStmt, IrType, IrValue, SimHost, SimPrincipal, SimRequest,
    SimResponse, CAP_HTML_RENDER, CAP_HTTP_FILE_TEXT, DEFAULT_LAW_SEED,
};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs;
use std::path::Path;
use std::time::Instant;

const MAX_PRELOAD_BYTES: u64 = 1_048_576;

#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum OneOrMany { One(String), Many(Vec<String>) }
impl OneOrMany {
    fn as_vec(&self) -> Vec<&str> {
        match self { Self::One(s) => vec![s.as_str()], Self::Many(v) => v.iter().map(String::as_str).collect() }
    }
}

#[derive(Debug, Deserialize)]
struct PrincipalSpec {
    subject: String,
    role: String,
    #[serde(default)] scope_mask: u64,
    #[serde(default)] pack: Option<String>,
}
impl PrincipalSpec {
    fn to_principal(&self) -> SimPrincipal {
        SimPrincipal::new(&self.subject, &self.role, self.scope_mask, self.pack.clone())
    }
}

fn default_get() -> String { "GET".to_string() }

#[derive(Debug, Deserialize)]
struct WebCaseSpec {
    #[serde(default)] name: Option<String>, #[serde(default = "default_get")] method: String, path: String,
    #[serde(default)] query: BTreeMap<String, String>, #[serde(default)] headers: BTreeMap<String, String>,
    #[serde(default)] body: String, #[serde(default)] principal: Option<PrincipalSpec>,
    #[serde(default)] expect_status: Option<u16>, #[serde(default)] expect_contains: Option<OneOrMany>,
    #[serde(default)] expect_not_contains: Option<OneOrMany>, #[serde(default)] expect_header: BTreeMap<String, String>,
    #[serde(default)] expect_tag: Option<OneOrMany>, #[serde(default)] expect_title: Option<String>,
}

#[derive(Debug, Deserialize)]
struct ViewCaseSpec {
    #[serde(default)] name: Option<String>, view: String, #[serde(default)] args: Vec<serde_json::Value>,
    #[serde(default)] expect_contains: Option<OneOrMany>, #[serde(default)] expect_not_contains: Option<OneOrMany>,
    #[serde(default)] expect_tag: Option<OneOrMany>, #[serde(default)] expect_title: Option<String>,
}

#[derive(Debug, Deserialize)]
struct McpCaseSpec {
    #[serde(default)] name: Option<String>, tool: String, #[serde(default)] args: Vec<serde_json::Value>,
    #[serde(default)] principal: Option<PrincipalSpec>, #[serde(default)] expect_error: Option<bool>,
    #[serde(default)] expect_code: Option<String>,
    #[serde(default)] expect_contains: Option<OneOrMany>, #[serde(default)] expect_not_contains: Option<OneOrMany>,
}

#[derive(Debug, Serialize)]
struct CaseReport {
    name: String, passed: bool,
    #[serde(skip_serializing_if = "Option::is_none")] status: Option<u16>,
    detail: String,
}
impl CaseReport {
    fn new(name: impl Into<String>, passed: bool, status: Option<u16>, detail: impl Into<String>) -> Self {
        Self { name: name.into(), passed, status, detail: detail.into() }
    }
    fn eval_err(name: impl Into<String>, err: impl std::fmt::Display) -> Self {
        Self::new(name, false, None, format!("eval error: {err}"))
    }
}

#[derive(Debug, Serialize)]
struct TestReportJson<'a> {
    file: &'a str, domain: &'a str, tier: &'static str, ok: bool,
    passed: usize, total: usize, failed: usize, elapsed_us: u64,
    trace_sha256: &'a str, cases: &'a [CaseReport],
}

fn parse_seed(raw: &str) -> Result<u64, String> {
    let clean = raw.trim().replace('_', "");
    if clean.is_empty() { return Ok(DEFAULT_LAW_SEED); }
    match clean.strip_prefix("0x").or_else(|| clean.strip_prefix("0X")) {
        Some(hex) => u64::from_str_radix(hex, 16), None => clean.parse::<u64>(),
    }.map_err(|_| format!("invalid --seed '{raw}': expected unsigned decimal or 0x hex u64"))
}

fn parse_fuel(raw: &str) -> Result<u64, String> {
    let clean = raw.trim().replace('_', "");
    if clean.is_empty() { return Ok(EvalConfig::default().fuel); }
    let n = clean.parse::<u64>().map_err(|_| format!("invalid --fuel '{raw}': expected positive u64"))?;
    if n == 0 { return Err("invalid --fuel '0': must be >= 1".to_string()); }
    Ok(n)
}
fn fmt_elapsed(us: u64) -> String {
    if us >= 1_000 { format!("{:.2} ms", us as f64 / 1_000.0) } else { format!("{us} us") }
}
fn read_suite<T: DeserializeOwned>(path: &str, kind: &str) -> Result<Vec<T>, String> {
    let raw = fs::read_to_string(path).map_err(|e| format!("failed to read --suite '{path}': {e}"))?;
    let specs: Vec<T> = serde_json::from_str(&raw).map_err(|e| format!("invalid {kind} --suite JSON '{path}': {e}"))?;
    if specs.is_empty() { return Err(format!("empty --suite '{path}': expected at least one {kind} case")); }
    Ok(specs)
}

fn html_view_arity(html_mod: &IrModule, view_name: &str) -> Option<usize> {
    let san: String = view_name.chars().map(|c| match c { '/' | '-' | '.' => '_', o => o }).collect();
    let cand = format!("render_{san}");
    html_mod.functions.iter().find(|f| f.name == cand || f.name == view_name).map(|f| f.params.len())
}

fn prepare_web_expr(expr: &mut IrExpr, html_mod: Option<&IrModule>, files: &mut BTreeSet<String>) {
    match expr {
        IrExpr::Lit(_) | IrExpr::Var(_) => {}
        IrExpr::Unary { expr, .. } | IrExpr::Try(expr) | IrExpr::Cast { expr, .. }
        | IrExpr::Field { base: expr, .. } | IrExpr::ArrayRepeat { value: expr, .. } => prepare_web_expr(expr, html_mod, files),
        IrExpr::Binary { lhs, rhs, .. } | IrExpr::Index { base: lhs, index: rhs } => { prepare_web_expr(lhs, html_mod, files); prepare_web_expr(rhs, html_mod, files); }
        IrExpr::Call { args, .. } | IrExpr::EnumLit { args, .. } | IrExpr::ArrayLit(args) => { for a in args { prepare_web_expr(a, html_mod, files); } }
        IrExpr::CapCall { cap, args } => {
            for a in args.iter_mut() { prepare_web_expr(a, html_mod, files); }
            if cap.as_str() == CAP_HTTP_FILE_TEXT { if let Some(IrExpr::Lit(IrLit::Str(p))) = args.first() { files.insert(p.clone()); } }
            else if cap.as_str() == CAP_HTML_RENDER && args.len() >= 2 {
                if let (Some(hm), IrExpr::Lit(IrLit::Str(view))) = (html_mod, &args[0]) {
                    if html_view_arity(hm, view) == Some(0) { args[1] = IrExpr::ArrayLit(Vec::new()); }
                }
            }
        }
        IrExpr::StructLit { fields, .. } => { for (_, v) in fields { prepare_web_expr(v, html_mod, files); } }
        IrExpr::IfExpr { cond, then_expr, else_expr } => { prepare_web_expr(cond, html_mod, files); prepare_web_expr(then_expr, html_mod, files); prepare_web_expr(else_expr, html_mod, files); }
        IrExpr::MethodCall { receiver, args, .. } => { prepare_web_expr(receiver, html_mod, files); for a in args { prepare_web_expr(a, html_mod, files); } }
        IrExpr::OptionLit(inner) => { if let Some(e) = inner { prepare_web_expr(e, html_mod, files); } }
        IrExpr::Fold { start, end, init, body, .. } => { prepare_web_expr(start, html_mod, files); prepare_web_expr(end, html_mod, files); prepare_web_expr(init, html_mod, files); prepare_web_stmts(body, html_mod, files); }
        IrExpr::Block(stmts) => prepare_web_stmts(stmts, html_mod, files),
    }
}

fn prepare_web_stmts(stmts: &mut [IrStmt], html_mod: Option<&IrModule>, files: &mut BTreeSet<String>) {
    for stmt in stmts {
        match stmt {
            IrStmt::Let { value, .. } | IrStmt::Assign { value, .. } | IrStmt::AssignField { value, .. } | IrStmt::Expr(value) => prepare_web_expr(value, html_mod, files),
            IrStmt::AssignIndex { index, value, .. } => { prepare_web_expr(index, html_mod, files); prepare_web_expr(value, html_mod, files); }
            IrStmt::If { cond, then_body, else_body } => { prepare_web_expr(cond, html_mod, files); prepare_web_stmts(then_body, html_mod, files); prepare_web_stmts(else_body, html_mod, files); }
            IrStmt::Match { scrutinee, arms } => { prepare_web_expr(scrutinee, html_mod, files); for arm in arms { prepare_web_stmts(&mut arm.body, html_mod, files); } }
            IrStmt::ForBounded { body, .. } => prepare_web_stmts(body, html_mod, files),
            IrStmt::Return(opt) => { if let Some(e) = opt { prepare_web_expr(e, html_mod, files); } }
        }
    }
}

fn preload_web_files(app_file: &Path, paths: &BTreeSet<String>, host: &mut SimHost) {
    if paths.is_empty() { return; }
    let mut roots = Vec::new();
    if let Some(p) = app_file.parent().filter(|p| !p.as_os_str().is_empty()) {
        roots.push(p);
        if let Some(g) = p.parent().filter(|p| !p.as_os_str().is_empty()) { roots.push(g); }
    }
    roots.push(Path::new("."));
    for rel in paths {
        let rp = Path::new(rel);
        if rel.is_empty() || rp.is_absolute() || rel.split(['/', '\\']).any(|s| s == "..") { continue; }
        for root in &roots {
            let cand = root.join(rp);
            if fs::metadata(&cand).is_ok_and(|m| m.is_file() && m.len() <= MAX_PRELOAD_BYTES) {
                if let Ok(text) = fs::read_to_string(&cand) { host.web.register_file(rel.clone(), text); break; }
            }
        }
    }
}

fn summarize_trace_field(s: &mut String) {
    if s.len() <= 256 { return; }
    let h = s.as_bytes().iter().fold(0xcbf2_9ce4_8422_2325u64, |acc, &b| (acc ^ u64::from(b)).wrapping_mul(0x0000_0100_0000_01b3));
    *s = format!("len={}:fnv1a={h:016x}", s.len());
}

fn compact_trace_digest(host: &mut SimHost) -> String {
    host.trace.events.retain(|ev| !(ev.kind == "cap" && ev.target == "html::concat"));
    for ev in &mut host.trace.events {
        for a in &mut ev.args { summarize_trace_field(a); }
        summarize_trace_field(&mut ev.outcome);
    }
    host.trace.canonical_digest().sha256
}

fn split_path_and_query(raw: &str) -> (String, BTreeMap<String, String>) {
    let clean = raw.split('#').next().unwrap_or(raw);
    let mut query = BTreeMap::new();
    let Some((path, qs)) = clean.split_once('?') else { return (clean.to_string(), query); };
    for pair in qs.split('&').filter(|p| !p.is_empty()) {
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        query.insert(k.to_string(), v.to_string());
    }
    (path.to_string(), query)
}

fn response_header<'a>(resp: &'a SimResponse, name: &str) -> Option<&'a str> {
    resp.headers.iter().find(|(k, _)| k.eq_ignore_ascii_case(name)).map(|(_, v)| v.as_str())
        .or_else(|| name.eq_ignore_ascii_case("content-type").then_some(resp.content_type.as_str()))
}

fn check_html_assertions(resp: &SimResponse, contains: &Option<OneOrMany>, not_contains: &Option<OneOrMany>, tags: &Option<OneOrMany>, title: &Option<String>, errs: &mut Vec<String>) {
    if let Some(needles) = contains {
        for n in needles.as_vec() { if !resp.body.contains(n) { errs.push(format!("body missing {n:?}")); } }
    }
    if let Some(needles) = not_contains {
        for n in needles.as_vec() { if resp.body.contains(n) { errs.push(format!("body contained forbidden {n:?}")); } }
    }
    let doc = resp.html_doc();
    if let Some(want_tags) = tags {
        for t in want_tags.as_vec() { if !doc.has_tag(t) { errs.push(format!("HTML missing tag <{t}>")); } }
    }
    if let Some(want) = title {
        let actual = doc.title().map(|t| t.trim().to_string());
        if actual.as_deref() != Some(want.trim()) {
            errs.push(format!("HTML <title> expected {:?}, got {:?}", want.trim(), actual));
        }
    }
}

fn check_web_assertions(resp: &SimResponse, spec: &WebCaseSpec) -> Vec<String> {
    let mut errs = Vec::new();
    if let Some(want) = spec.expect_status { if resp.status != want { errs.push(format!("expected status {want}, got {}", resp.status)); } }
    for (hdr, want) in &spec.expect_header {
        match response_header(resp, hdr) {
            Some(a) if a == want => {}
            Some(a) => errs.push(format!("header '{hdr}' expected {want:?}, got {a:?}")),
            None => errs.push(format!("missing expected header '{hdr}'")),
        }
    }
    check_html_assertions(resp, &spec.expect_contains, &spec.expect_not_contains, &spec.expect_tag, &spec.expect_title, &mut errs);
    errs
}

fn dispatch_web_request(lowered: &r2r_axum::AxumLoweredIr, host: &mut SimHost, mut req: SimRequest, eval_cfg: &EvalConfig) -> Result<SimResponse, String> {
    let matched = lowered.routes.iter().enumerate()
        .find(|(_, r)| r.method.eq_ignore_ascii_case(&req.method) && r.path == req.path)
        .map(|(idx, _)| (idx, BTreeMap::new()))
        .or_else(|| r2r_axum::match_route(&lowered.routes, &req.method, &req.path));
    if let Some((idx, params)) = matched {
        req.params.extend(params);
        run_web_request(&lowered.module, host, &lowered.routes[idx].fn_name, req, eval_cfg).map_err(|e| e.to_string())
    } else if let Some(ref nf) = lowered.not_found_fn {
        run_web_request(&lowered.module, host, nf, req, eval_cfg).map_err(|e| e.to_string())
    } else {
        host.record_event("web_unmatched", &req.path, vec![req.method.clone()], "status:404", None);
        Ok(SimResponse::not_found("Not Found"))
    }
}

fn run_web_tests(file: &str, src: &str, suite_path: &str, seed: u64, eval_cfg: &EvalConfig) -> Result<(Vec<CaseReport>, String), String> {
    let mut lowered = r2r_axum::lower_to_ir(Path::new(file), src).map_err(|e| e.to_string())?;
    let mut host = SimHost::new("web", &lowered.module.name, seed, FaultProfile::none());
    let html_mod = if !lowered.html_ir.views.is_empty() || !lowered.html_ir.layouts.is_empty() || !lowered.html_ir.partials.is_empty() {
        Some(r2r_html::lower_html_ir(&lowered.html_ir).map_err(|e| e.to_string())?)
    } else { None };
    let mut file_paths = BTreeSet::new();
    for f in &mut lowered.module.functions { prepare_web_stmts(&mut f.body, html_mod.as_ref(), &mut file_paths); }
    if let Some(hm) = html_mod { host.web.mount_html_module("views", hm); }
    preload_web_files(Path::new(file), &file_paths, &mut host);

    let mut cases = Vec::new();
    if !suite_path.trim().is_empty() {
        for (idx, spec) in read_suite::<WebCaseSpec>(suite_path, "web")?.into_iter().enumerate() {
            let method = spec.method.to_ascii_uppercase();
            let (clean_path, mut query) = split_path_and_query(&spec.path);
            query.extend(spec.query.clone());
            let name = spec.name.clone().unwrap_or_else(|| format!("#{} {} {}", idx + 1, method, spec.path));
            let mut req = SimRequest::new(method, clean_path);
            req.query = query;
            req.headers = spec.headers.clone();
            req.body = spec.body.clone();
            req.principal = spec.principal.as_ref().map(PrincipalSpec::to_principal);
            match dispatch_web_request(&lowered, &mut host, req, eval_cfg) {
                Ok(resp) => {
                    let errs = check_web_assertions(&resp, &spec);
                    let detail = if errs.is_empty() { format!("status={} bytes={}", resp.status, resp.body.len()) } else { errs.join("; ") };
                    cases.push(CaseReport::new(name, errs.is_empty(), Some(resp.status), detail));
                }
                Err(err) => cases.push(CaseReport::eval_err(name, err)),
            }
        }
    } else {
        for route in &lowered.routes {
            if route.path.contains(':') || route.path.contains('{') || route.path.contains('*') { continue; }
            if route.has_auth_guard {
                let name = format!("{} {} (unauth guard probe)", route.method, route.path);
                match dispatch_web_request(&lowered, &mut host, SimRequest::new(&route.method, &route.path), eval_cfg) {
                    Ok(r) => cases.push(CaseReport::new(name, r.status == 401, Some(r.status),
                        if r.status == 401 { "401 Unauthorized (auth guard enforced)".into() } else { format!("expected 401, got {}", r.status) })),
                    Err(err) => cases.push(CaseReport::eval_err(name, err)),
                }
            } else if route.method == "GET" {
                let name = format!("GET {}", route.path);
                match dispatch_web_request(&lowered, &mut host, SimRequest::get(&route.path), eval_cfg) {
                    Ok(r) => cases.push(CaseReport::new(name, r.status < 500, Some(r.status), format!("status={} bytes={}", r.status, r.body.len()))),
                    Err(err) => cases.push(CaseReport::eval_err(name, err)),
                }
            }
        }
        if lowered.not_found_fn.is_some() {
            let name = "GET /__r2r_tier0_not_found_probe__ (not_found)";
            match dispatch_web_request(&lowered, &mut host, SimRequest::get("/__r2r_tier0_not_found_probe__"), eval_cfg) {
                Ok(r) => cases.push(CaseReport::new(name, r.status == 404, Some(r.status),
                    if r.status == 404 { format!("status=404 bytes={}", r.body.len()) } else { format!("expected 404, got {}", r.status) })),
                Err(err) => cases.push(CaseReport::eval_err(name, err)),
            }
        }
        if cases.is_empty() {
            cases.push(CaseReport::new("module validate", true, None, format!("lowered {} route(s) cleanly", lowered.routes.len())));
        }
    }
    Ok((cases, compact_trace_digest(&mut host)))
}

fn stub_value_for_type(ty: &IrType, name: &str) -> IrValue {
    match ty {
        IrType::Str => IrValue::Str(format!("stub_{name}")), IrType::Bool => IrValue::Bool(true),
        IrType::U8 => IrValue::U8(1), IrType::U16 => IrValue::U16(1), IrType::U32 => IrValue::U32(1),
        IrType::U64 => IrValue::U64(1), IrType::Usize => IrValue::Usize(1), IrType::I32 => IrValue::I32(1),
        IrType::I64 => IrValue::I64(1), IrType::F32 => IrValue::F32(1.0), IrType::F64 => IrValue::F64(1.0),
        IrType::Bytes => IrValue::Bytes(Vec::new()), IrType::Vec(_) => IrValue::Array(Vec::new()),
        IrType::Option(_) => IrValue::Option(None), _ => IrValue::Unit,
    }
}

fn json_to_ir_value(val: &serde_json::Value, ty: Option<&IrType>) -> Result<IrValue, String> {
    match val {
        serde_json::Value::Null => Ok(if matches!(ty, Some(IrType::Option(_))) { IrValue::Option(None) } else { IrValue::Unit }),
        serde_json::Value::Bool(b) => Ok(IrValue::Bool(*b)),
        serde_json::Value::String(s) => Ok(IrValue::Str(s.clone())),
        serde_json::Value::Number(n) => match ty {
            Some(IrType::I32) => n.as_i64().and_then(|v| i32::try_from(v).ok()).map(IrValue::I32).ok_or_else(|| format!("invalid i32 {n}")),
            Some(IrType::U64) => n.as_u64().map(IrValue::U64).ok_or_else(|| format!("invalid u64 {n}")),
            Some(IrType::U32) => n.as_u64().and_then(|v| u32::try_from(v).ok()).map(IrValue::U32).ok_or_else(|| format!("invalid u32 {n}")),
            Some(IrType::F64) => n.as_f64().map(IrValue::F64).ok_or_else(|| format!("invalid f64 {n}")),
            _ => n.as_i64().map(IrValue::I64).or_else(|| n.as_u64().map(IrValue::U64)).or_else(|| n.as_f64().map(IrValue::F64))
                .ok_or_else(|| format!("unsupported number {n}")),
        },
        serde_json::Value::Array(items) => {
            let elem_ty = match ty { Some(IrType::Vec(inner)) => Some(inner.as_ref()), _ => None };
            items.iter().map(|it| json_to_ir_value(it, elem_ty)).collect::<Result<Vec<_>, _>>().map(IrValue::Array)
        }
        serde_json::Value::Object(_) => Ok(IrValue::Str(val.to_string())),
    }
}

fn eval_json_args(ir_fn: Option<&IrFn>, args: &[serde_json::Value]) -> Result<Vec<IrValue>, String> {
    args.iter().enumerate().map(|(i, v)| json_to_ir_value(v, ir_fn.and_then(|f| f.params.get(i)).map(|p| &p.ty))).collect()
}

fn stub_args_for_fn(f: &IrFn) -> Vec<IrValue> {
    f.params.iter().map(|p| stub_value_for_type(&p.ty, &p.name)).collect()
}

fn run_views_tests(file: &str, src: &str, suite_path: &str, seed: u64, eval_cfg: &EvalConfig) -> Result<(Vec<CaseReport>, String), String> {
    let html_mod = r2r_html::lower_to_ir(Path::new(file), src).map_err(|e| e.to_string())?;
    validate_module(&html_mod).map_err(|errs| errs.iter().map(ToString::to_string).collect::<Vec<_>>().join("; "))?;
    let mut host = SimHost::new("views", &html_mod.name, seed, FaultProfile::none());
    host.web.mount_html_module("views", html_mod.clone());

    let mut cases = Vec::new();
    if !suite_path.trim().is_empty() {
        for spec in read_suite::<ViewCaseSpec>(suite_path, "views")? {
            let fn_name = if html_mod.functions.iter().any(|f| f.name == spec.view) { spec.view.clone() } else { format!("render_{}", spec.view) };
            let name = spec.name.unwrap_or_else(|| fn_name.clone());
            let Some(ir_fn) = html_mod.functions.iter().find(|f| f.name == fn_name) else {
                cases.push(CaseReport::new(name, false, None, format!("unknown view function '{fn_name}'")));
                continue;
            };
            let ir_args = eval_json_args(Some(ir_fn), &spec.args)?;
            match eval_fn_with_host(&html_mod, &fn_name, ir_args, eval_cfg, &mut host) {
                Ok(IrValue::Str(rendered)) => {
                    host.record_event("view_render", &fn_name, Vec::new(), "ok", None);
                    let resp = SimResponse::ok_html(rendered);
                    let mut errs = Vec::new();
                    check_html_assertions(&resp, &spec.expect_contains, &spec.expect_not_contains, &spec.expect_tag, &spec.expect_title, &mut errs);
                    let detail = if errs.is_empty() { format!("rendered {} bytes", resp.body.len()) } else { errs.join("; ") };
                    cases.push(CaseReport::new(name, errs.is_empty(), None, detail));
                }
                Ok(other) => cases.push(CaseReport::new(name, false, None, format!("expected HTML string, got {other}"))),
                Err(err) => cases.push(CaseReport::eval_err(name, err)),
            }
        }
    } else {
        for f in html_mod.functions.iter().filter(|f| f.name.starts_with("render_")) {
            match eval_fn_with_host(&html_mod, &f.name, stub_args_for_fn(f), eval_cfg, &mut host) {
                Ok(IrValue::Str(rendered)) => {
                    host.record_event("view_render", &f.name, Vec::new(), "ok", None);
                    cases.push(CaseReport::new(&f.name, true, None, format!("rendered {} bytes", rendered.len())));
                }
                Ok(other) => cases.push(CaseReport::new(&f.name, false, None, format!("expected HTML string, got {other}"))),
                Err(err) => cases.push(CaseReport::eval_err(&f.name, err)),
            }
        }
        if cases.is_empty() {
            cases.push(CaseReport::new("views validate", true, None, format!("validated {} function(s)", html_mod.functions.len())));
        }
    }
    Ok((cases, compact_trace_digest(&mut host)))
}

fn run_mcp_tests(file: &str, src: &str, suite_path: &str, seed: u64, eval_cfg: &EvalConfig) -> Result<(Vec<CaseReport>, String), String> {
    let lowered = r2r_rmcp::lower_to_ir(Path::new(file), src).map_err(|e| e.to_string())?;
    let mut host = SimHost::new("mcp", &lowered.module.name, seed, FaultProfile::none());
    let mut cases = Vec::new();

    if !suite_path.trim().is_empty() {
        for (idx, spec) in read_suite::<McpCaseSpec>(suite_path, "mcp")?.into_iter().enumerate() {
            let name = spec.name.clone().unwrap_or_else(|| format!("#{} tool {}", idx + 1, spec.tool));
            let Some(meta) = lowered.tools.iter().find(|t| t.name == spec.tool || t.fn_name == spec.tool) else {
                cases.push(CaseReport::new(name, false, None, format!("unknown MCP tool '{}'", spec.tool)));
                continue;
            };
            let ir_fn = lowered.module.functions.iter().find(|f| f.name == meta.fn_name);
            let ir_args = eval_json_args(ir_fn, &spec.args)?;
            let principal = spec.principal.as_ref().map(PrincipalSpec::to_principal);
            match run_mcp_tool(&lowered.module, &mut host, &meta.fn_name, ir_args, principal, eval_cfg) {
                Ok(res) => {
                    let mut errs = Vec::new();
                    let expect_err = spec.expect_error.unwrap_or(false);
                    if res.is_error != expect_err {
                        errs.push(format!("expected is_error={expect_err}, got {} (code={:?}, text={:?})", res.is_error, res.code, res.text));
                    }
                    if let Some(ref want) = spec.expect_code {
                        if res.code.as_deref() != Some(want.as_str()) { errs.push(format!("expected code {want:?}, got {:?}", res.code)); }
                    }
                    if let Some(ref needles) = spec.expect_contains {
                        for n in needles.as_vec() { if !res.text.contains(n) { errs.push(format!("result missing {n:?}")); } }
                    }
                    if let Some(ref needles) = spec.expect_not_contains {
                        for n in needles.as_vec() { if res.text.contains(n) { errs.push(format!("result contained forbidden {n:?}")); } }
                    }
                    let detail = if !errs.is_empty() { errs.join("; ") }
                        else if res.is_error { format!("error({}) {}", res.code.as_deref().unwrap_or("err"), res.text) }
                        else { format!("ok bytes={}", res.text.len()) };
                    cases.push(CaseReport::new(name, errs.is_empty(), None, detail));
                }
                Err(err) => cases.push(CaseReport::eval_err(name, err)),
            }
        }
    } else {
        for tool in &lowered.tools {
            let args = lowered.module.functions.iter().find(|f| f.name == tool.fn_name).map(stub_args_for_fn).unwrap_or_default();
            let name = if tool.has_auth_guard { format!("tool {} (unauth guard probe)", tool.name) } else { format!("tool {}", tool.name) };
            match run_mcp_tool(&lowered.module, &mut host, &tool.fn_name, args, None, eval_cfg) {
                Ok(res) => {
                    let passed = if tool.has_auth_guard { res.is_error } else { !res.is_error };
                    let detail = if passed && tool.has_auth_guard { format!("rejected unauthenticated ({})", res.code.as_deref().unwrap_or("unauthorized")) }
                        else if passed { format!("ok bytes={}", res.text.len()) }
                        else if tool.has_auth_guard { "expected unauthenticated guard rejection".into() }
                        else { format!("unexpected tool error: {}", res.text) };
                    cases.push(CaseReport::new(name, passed, None, detail));
                }
                Err(err) => cases.push(CaseReport::eval_err(name, err)),
            }
        }
        if cases.is_empty() { cases.push(CaseReport::new("mcp validate", true, None, "validated 0 tools")); }
    }
    Ok((cases, compact_trace_digest(&mut host)))
}

fn format_text(report: &TestReportJson<'_>) -> String {
    let mut out = String::new();
    let badge = if report.ok { "PASS" } else { "FAIL" };
    let short_hash = &report.trace_sha256[..report.trace_sha256.len().min(16)];
    let _ = writeln!(out, "r2r test --tier0 {} (domain={}, tier={})", report.file, report.domain, report.tier);
    let _ = writeln!(out, "result: {badge}  passed={}/{}  failed={}  trace_sha256={short_hash}..  ({})",
        report.passed, report.total, report.failed, fmt_elapsed(report.elapsed_us));
    for case in report.cases {
        let _ = writeln!(out, "  [{}] {}: {}", if case.passed { "PASS" } else { "FAIL" }, case.name, case.detail);
    }
    out.trim_end_matches('\n').to_string()
}

pub fn run_test(file: &str, tier0: bool, suite: &str, seed_raw: &str, fuel_raw: &str, format: &str) -> Result<String, String> {
    if !tier0 { return Err("r2r test currently requires --tier0 (in-memory SimHost execution); pass --tier0".into()); }
    if format != "text" && format != "json" { return Err(format!("invalid --format '{format}': expected 'text' or 'json'")); }
    let seed = parse_seed(seed_raw)?;
    let eval_cfg = EvalConfig { fuel: parse_fuel(fuel_raw)?, ..EvalConfig::default() };
    let src = read_source_file(file)?;
    let root = DomainRegistry::detect_root(&src).map_err(|e| e.to_string())?;

    let started = Instant::now();
    let (domain, cases, trace_sha256) = match root.as_deref() {
        Some("application") => { let (c, h) = run_web_tests(file, &src, suite, seed, &eval_cfg)?; ("application", c, h) }
        Some("views") => { let (c, h) = run_views_tests(file, &src, suite, seed, &eval_cfg)?; ("views", c, h) }
        Some("mcp") => { let (c, h) = run_mcp_tests(file, &src, suite, seed, &eval_cfg)?; ("mcp", c, h) }
        Some(other) => return Err(format!("r2r test --tier0 supports 'application', 'views', and 'mcp'; '{file}' uses '{other}'")),
        None => return Err(format!("could not detect DSL root keyword in '{file}' (supports 'application', 'views', 'mcp')")),
    };
    let elapsed_us = started.elapsed().as_micros() as u64;
    let total = cases.len();
    let passed = cases.iter().filter(|c| c.passed).count();
    let failed = total - passed;
    let ok = failed == 0 && total > 0;
    let report = TestReportJson { file, domain, tier: "tier0", ok, passed, total, failed, elapsed_us, trace_sha256: &trace_sha256, cases: &cases };
    let rendered = if format == "json" {
        serde_json::to_string_pretty(&report).map_err(|e| format!("failed to serialize test JSON: {e}"))?
    } else {
        format_text(&report)
    };
    if ok { Ok(rendered) } else { Err(rendered) }
}
