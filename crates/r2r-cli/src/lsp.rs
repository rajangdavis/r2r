#![forbid(unsafe_code)]

//! Native JSON-RPC 2.0 stdio Language Server (`r2r lsp`) with instant domain
//! checking, workspace attribution, hover, definition, completion, symbols,
//! and semantic tokens.

#[path = "lsp_codec.rs"]
pub(crate) mod lsp_codec;
#[path = "lsp_features.rs"]
pub(crate) mod lsp_features;
#[path = "lsp_workspace.rs"]
pub(crate) mod lsp_workspace;
#[path = "lsp/status.rs"]
mod status;

use lsp_codec::{
    normalize_lsp_range, span_to_lsp_range, transition, LifecycleAction, LspPhase,
};
use lsp_workspace::{classify_source, is_rbst, path_to_uri, uri_to_path, FileKind, Workspace};
use r2r_core::fragments::with_source_overlay;
use r2r_core::{
    CompilePolicy, Diagnostic, DomainRegistry, InvariantSuite, ReflectionTable, Severity,
};
use r2r_ir::{eval_module_laws, EvalConfig, DEFAULT_LAW_SEED};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::io::{self, BufRead, Write};
use std::path::{Path, PathBuf};

const LSP_LAW_FUEL: u64 = 50_000;
const MAX_LSP_FRAME_BYTES: usize = 16 * 1024 * 1024;

/// Mutable document, workspace, and lifecycle state for one LSP session.
pub struct LspState {
    pub phase: LspPhase,
    pub documents: BTreeMap<String, String>,
    workspace: Workspace,
    registry: DomainRegistry,
    suite: InvariantSuite,
    published: BTreeMap<String, BTreeSet<String>>,
    reflections: BTreeMap<PathBuf, ReflectionTable>,
    raw_diagnostics: BTreeMap<String, Vec<Diagnostic>>,
}

impl Default for LspState {
    fn default() -> Self { Self::new() }
}

impl LspState {
    pub fn new() -> Self {
        Self {
            phase: LspPhase::Uninitialized,
            documents: BTreeMap::new(),
            workspace: Workspace::default(),
            registry: crate::runtime::default_registry(),
            suite: crate::runtime::default_suite(),
            published: BTreeMap::new(),
            reflections: BTreeMap::new(),
            raw_diagnostics: BTreeMap::new(),
        }
    }
}

fn canon(path: &Path) -> PathBuf {
    std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf())
}

fn same_path(a: &Path, b: &Path) -> bool { canon(a) == canon(b) }

fn find_law_line_zero_based(source: &str, law_name: &str) -> u32 {
    let needle_sym = format!("law :{law_name}");
    let needle_str = format!("law \"{law_name}\"");
    for (idx, line) in source.lines().enumerate() {
        if line.contains(&needle_sym) || line.contains(&needle_str) { return idx as u32; }
    }
    0
}

fn lsp_diag(sl: u32, sc: u32, el: u32, ec: u32, severity: u8, code: &str, source: &str, message: String) -> Value {
    let (sl, sc, el, ec) = normalize_lsp_range(sl, sc, el, ec);
    json!({
        "range": { "start": { "line": sl, "character": sc }, "end": { "line": el, "character": ec } },
        "severity": severity, "code": code, "source": source, "message": message
    })
}

fn source_for_path(target: Option<&Path>, open_path: &Path, open_text: &str, overlay: &BTreeMap<PathBuf, String>) -> String {
    let Some(t) = target else { return open_text.to_string(); };
    if same_path(t, open_path) { return open_text.to_string(); }
    if let Some((_, src)) = overlay.iter().find(|(p, _)| same_path(p, t)) { return src.clone(); }
    std::fs::read_to_string(t).unwrap_or_default()
}

fn related_span(src: &str, line: usize, col: usize) -> r2r_core::Span {
    let line_str = src.split('\n').nth(line.saturating_sub(1)).map(|l| l.strip_suffix('\r').unwrap_or(l)).unwrap_or("");
    let tok_len = line_str.chars().skip(col.saturating_sub(1)).take_while(|c| c.is_alphanumeric() || matches!(c, '_' | '?' | '!')).count().max(1);
    r2r_core::Span { line: line.max(1), col: col.max(1), end_line: line.max(1), end_col: col.max(1) + tok_len }
}

fn diagnostic_value(d: &Diagnostic, open_path: &Path, open_uri: &str, open_text: &str, documents: &BTreeMap<String, String>, overlay: &BTreeMap<PathBuf, String>) -> Value {
    let severity = match d.severity { Severity::Error => 1, Severity::Warning => 2, Severity::Notice => 3 };
    let code = d.code.as_deref().unwrap_or("E-R2R");
    let (sl, sc, el, ec) = match d.span {
        Some(span) => {
            let target = d.path.as_deref().map(Path::new).filter(|p| !p.as_os_str().is_empty());
            let src = source_for_path(target, open_path, open_text, overlay);
            span_to_lsp_range(&src, &span)
        }
        None => (0, 0, 0, 1),
    };
    let mut val = lsp_diag(sl, sc, el, ec, severity, code, "r2r", d.message.clone());
    if !d.related.is_empty() {
        let rels: Vec<Value> = d.related.iter().map(|rel| {
            let rel_target = (!rel.path.is_empty()).then(|| Path::new(rel.path.as_str()));
            let rel_uri = resolve_diag_uri(rel_target, open_path, open_uri, documents);
            let rel_src = source_for_path(rel_target, open_path, open_text, overlay);
            let (rsl, rsc, rel_el, rel_ec) = span_to_lsp_range(&rel_src, &related_span(&rel_src, rel.line, rel.col));
            json!({ "location": { "uri": rel_uri, "range": { "start": { "line": rsl, "character": rsc }, "end": { "line": rel_el, "character": rel_ec } } }, "message": rel.message })
        }).collect();
        val["relatedInformation"] = Value::Array(rels);
    }
    val
}

/// Fuel-bounded Tier-0 law diagnostics for core / zero_core units.
fn law_diagnostics(source: &str) -> Vec<Value> {
    let mut out = Vec::new();
    if DomainRegistry::detect_root(source).ok().flatten().as_deref() != Some("core") { return out; }
    let Ok(module) = r2r_zero_dsl::lower_to_ir("<lsp>", source) else { return out };
    if module.laws.is_empty() { return out; }
    let cfg = EvalConfig { fuel: LSP_LAW_FUEL, ..EvalConfig::default() };
    let report = eval_module_laws(&module, DEFAULT_LAW_SEED, None, &cfg);
    for law in &report.laws {
        if law.passed { continue; }
        let line = find_law_line_zero_based(source, &law.name);
        let detail = match &law.failure {
            Some(f) => {
                let args = f.shrunk_args.iter().map(|(k, v)| format!("{k}={v}")).collect::<Vec<_>>().join(", ");
                match &f.error {
                    Some(err) => format!("Tier-0 law {} failed ({err}; counterexample: {args})", law.name),
                    None => format!("Tier-0 law {} violated (counterexample: {args})", law.name),
                }
            }
            None => format!("Tier-0 law {} failed", law.name),
        };
        out.push(lsp_diag(line, 0, line, 80, 1, "L-TIER0-LAW", "r2r-tier0", detail));
    }
    out
}

fn resolve_diag_uri(
    target: Option<&Path>,
    open_path: &Path,
    open_uri: &str,
    documents: &BTreeMap<String, String>,
) -> String {
    let Some(path) = target.filter(|p| !p.as_os_str().is_empty()) else {
        return open_uri.to_string();
    };
    if same_path(path, open_path) { return open_uri.to_string(); }
    for doc_uri in documents.keys() {
        if let Some(dp) = uri_to_path(doc_uri) {
            if same_path(path, Path::new(&dp)) { return doc_uri.clone(); }
        }
    }
    path_to_uri(&path.to_string_lossy())
}

fn push_diagnostic(
    map: &mut BTreeMap<String, Vec<Value>>,
    raw: &mut BTreeMap<String, Vec<Diagnostic>>,
    d: &Diagnostic,
    open_path: &Path,
    open_uri: &str,
    open_text: &str,
    documents: &BTreeMap<String, String>,
    overlay: &BTreeMap<PathBuf, String>,
) {
    let target = d.path.as_deref().map(PathBuf::from).filter(|p| !p.as_os_str().is_empty());
    let uri = resolve_diag_uri(target.as_deref(), open_path, open_uri, documents);
    map.entry(uri.clone()).or_default().push(diagnostic_value(d, open_path, open_uri, open_text, documents, overlay));
    raw.entry(uri).or_default().push(d.clone());
}

fn build_overlay(documents: &BTreeMap<String, String>, open_path: &Path, text: &str) -> BTreeMap<PathBuf, String> {
    let mut overlay = BTreeMap::new();
    for (doc_uri, doc_text) in documents {
        if let Some(p) = uri_to_path(doc_uri) { overlay.insert(PathBuf::from(p), doc_text.clone()); }
    }
    overlay.insert(open_path.to_path_buf(), text.to_string());
    overlay
}

/// Compile the unit that owns an open file and attribute every diagnostic to the
/// file that raised it. Returns the compilation group and uri -> diagnostics.
fn compile_group(
    state: &mut LspState,
    open_path: &Path,
    open_uri: &str,
    text: &str,
) -> (String, BTreeMap<String, Vec<Value>>, BTreeMap<String, Vec<Diagnostic>>) {
    let mut map: BTreeMap<String, Vec<Value>> = BTreeMap::new();
    let mut raw: BTreeMap<String, Vec<Diagnostic>> = BTreeMap::new();
    map.insert(open_uri.to_string(), Vec::new());
    let overlay = build_overlay(&state.documents, open_path, text);
    let key_path = canon(open_path);
    let file_kind = classify_source(text, &state.registry);
    let roots: Vec<PathBuf> = match &file_kind {
        FileKind::Root(_) => vec![key_path.clone()],
        _ => state.workspace.parents_of(&key_path, &state.registry),
    };
    let group = roots.first().cloned().unwrap_or_else(|| key_path.clone()).to_string_lossy().into_owned();
    let is_nsh = matches!(&file_kind, FileKind::Root(r) if r == "nsh");
    if !is_nsh {
        if let Err(err) = r2r_core::prism_util::ParsedFile::parse(&*open_path.to_string_lossy(), text) {
            let syntax: Vec<Value> = err.diagnostics.iter()
                .map(|d| diagnostic_value(d, open_path, open_uri, text, &state.documents, &overlay)).collect();
            map.insert(open_uri.to_string(), syntax);
            raw.insert(open_uri.to_string(), err.diagnostics);
            return (group, map, raw);
        }
    }
    if roots.is_empty() { return (group, map, raw); }
    let policy = CompilePolicy::default();
    for root in roots {
        let source = source_for_path(Some(&root), open_path, text, &overlay);
        if source.trim().is_empty() { continue; }
        let checked = with_source_overlay(&overlay, || {
            state.registry.check_unit(&root.to_string_lossy(), &source, &policy, &state.suite)
        });
        match checked {
            Ok(unit) => {
                state.reflections.insert(canon(&root), unit.reflection);
                let warnings = with_source_overlay(&overlay, || {
                    state.registry.lint_unit(&root.to_string_lossy(), &source)
                });
                for w in &warnings {
                    push_diagnostic(&mut map, &mut raw, w, open_path, open_uri, text, &state.documents, &overlay);
                }
            }
            Err(err) => {
                state.reflections.remove(&canon(&root));
                for d in &err.diagnostics {
                    push_diagnostic(&mut map, &mut raw, d, open_path, open_uri, text, &state.documents, &overlay);
                }
            }
        }
        let law_uri = resolve_diag_uri(Some(&root), open_path, open_uri, &state.documents);
        for law in law_diagnostics(&source) {
            map.entry(law_uri.clone()).or_default().push(law);
        }
        for bd in status::boundary_diagnostics(&root, &source) {
            map.entry(law_uri.clone()).or_default().push(bd);
        }
    }
    (group, map, raw)
}

fn announce(uri: &str, diagnostics: Vec<Value>) -> Value {
    json!({ "jsonrpc": "2.0", "method": "textDocument/publishDiagnostics", "params": { "uri": uri, "diagnostics": diagnostics } })
}

/// Publish diagnostics for one document, clearing any stale URIs in its group.
fn publish(state: &mut LspState, uri: &str, text: &str) -> Vec<Value> {
    let Some(path_str) = uri_to_path(uri) else { return vec![announce(uri, Vec::new())]; };
    let path = PathBuf::from(path_str);
    if !is_rbst(&path) { return vec![announce(uri, Vec::new())]; }
    state.workspace.adopt_root(&path, &state.registry);
    state.workspace.index_text(&path, text, &state.registry);
    let (group, mut notes, mut raw_notes) = compile_group(state, &path, uri, text);
    notes.entry(uri.to_string()).or_default();
    if let Some(old) = state.published.remove(&group) {
        for stale in old {
            if !notes.get(&stale).is_some_and(|d| !d.is_empty()) { notes.insert(stale, Vec::new()); }
        }
    }
    for u in notes.keys() {
        let ds = raw_notes.remove(u).unwrap_or_default();
        if ds.is_empty() { state.raw_diagnostics.remove(u); } else { state.raw_diagnostics.insert(u.clone(), ds); }
    }
    let keep: BTreeSet<String> = notes.iter().filter(|(_, d)| !d.is_empty()).map(|(u, _)| u.clone()).collect();
    if !keep.is_empty() { state.published.insert(group, keep); }
    notes.into_iter().map(|(u, d)| announce(&u, d)).collect()
}

fn response(id: Option<Value>, result: Value) -> Vec<Value> {
    vec![json!({ "jsonrpc": "2.0", "id": id.unwrap_or(Value::Null), "result": result })]
}

fn error(id: Option<Value>, code: i64, message: &str) -> Vec<Value> {
    vec![json!({ "jsonrpc": "2.0", "id": id.unwrap_or(Value::Null), "error": { "code": code, "message": message } })]
}

fn text_document_uri(params: &Value) -> Option<&str> { params.get("textDocument")?.get("uri")?.as_str() }

fn document_text(state: &LspState, uri: &str) -> String {
    if let Some(doc) = state.documents.get(uri) { return doc.clone(); }
    uri_to_path(uri).and_then(|p| std::fs::read_to_string(p).ok()).unwrap_or_default()
}

fn initialize_root(params: &Value) -> Option<PathBuf> {
    if let Some(uri) = params.get("rootUri").and_then(Value::as_str) { return uri_to_path(uri).map(PathBuf::from); }
    if let Some(uri) = params.get("workspaceFolders").and_then(Value::as_array).and_then(|f| f.first()).and_then(|f| f.get("uri")).and_then(Value::as_str) {
        return uri_to_path(uri).map(PathBuf::from);
    }
    params.get("rootPath").and_then(Value::as_str).map(PathBuf::from)
}

fn config_root(params: &Value) -> Option<PathBuf> {
    let settings = params.get("settings")?;
    let candidates = [Some(settings), settings.get("r2r")];
    for obj in candidates.into_iter().flatten() {
        if let Some(uri) = obj.get("rootUri").and_then(Value::as_str) {
            if let Some(p) = uri_to_path(uri).map(PathBuf::from).filter(|p| p.is_dir()) { return Some(p); }
        }
        for key in ["root", "rootPath"] {
            if let Some(p) = obj.get(key).and_then(Value::as_str).map(PathBuf::from).filter(|p| p.is_dir()) { return Some(p); }
        }
    }
    None
}

fn reflection_for_uri(state: &mut LspState, uri: &str, text: &str) -> Option<ReflectionTable> {
    let path = PathBuf::from(uri_to_path(uri)?);
    let key_path = canon(&path);
    let roots = match classify_source(text, &state.registry) {
        FileKind::Root(_) => vec![key_path],
        _ => state.workspace.parents_of(&key_path, &state.registry),
    };
    roots.into_iter().find_map(|r| state.reflections.get(&canon(&r)).cloned())
}

/// Process one decoded JSON-RPC 2.0 LSP message and return outgoing messages.
pub fn process_lsp_message(state: &mut LspState, msg: &Value) -> Vec<Value> {
    if !msg.is_object() { return error(None, -32600, "invalid request"); }
    let method = msg.get("method").and_then(Value::as_str).unwrap_or("");
    let id = msg.get("id").cloned();
    let params = msg.get("params").unwrap_or(&Value::Null);
    let (next_phase, action) = transition(state.phase, method, id.is_some());
    state.phase = next_phase;
    match action {
        LifecycleAction::RejectNotInitialized => return error(id, -32002, "server not initialized"),
        LifecycleAction::RejectInvalidRequest => return error(id, -32600, "server is shutting down"),
        LifecycleAction::Exit(_) => return Vec::new(),
        LifecycleAction::Allow => {}
    }
    match method {
        "initialize" => {
            state.workspace.set_root(initialize_root(params));
            response(id, json!({
                "capabilities": status::extend_capabilities(lsp_features::capabilities()),
                "serverInfo": { "name": "r2r-lsp", "version": env!("CARGO_PKG_VERSION") }
            }))
        }
        "initialized" => Vec::new(),
        "shutdown" => response(id, Value::Null),
        "workspace/didChangeConfiguration" => {
            if let Some(root) = config_root(params) { state.workspace.set_root(Some(root)); }
            if id.is_some() { response(id, Value::Null) } else { Vec::new() }
        }
        "workspace/didChangeWatchedFiles" => {
            if let Some(changes) = params.get("changes").and_then(Value::as_array) {
                for ch in changes {
                    if let Some(p) = ch.get("uri").and_then(Value::as_str).and_then(uri_to_path) {
                        state.workspace.reindex_or_remove(Path::new(&p), &state.registry);
                    }
                }
            }
            Vec::new()
        }
        "textDocument/didOpen" => {
            let Some(td) = params.get("textDocument") else { return Vec::new() };
            let Some(uri) = td.get("uri").and_then(Value::as_str) else { return Vec::new() };
            let text = td.get("text").and_then(Value::as_str).unwrap_or("");
            state.documents.insert(uri.to_string(), text.to_string());
            publish(state, uri, text)
        }
        "textDocument/didChange" => {
            let Some(uri) = text_document_uri(params) else { return Vec::new() };
            let Some(text) = params.get("contentChanges").and_then(Value::as_array)
                .and_then(|c| c.last()).and_then(|c| c.get("text")).and_then(Value::as_str)
            else { return Vec::new(); };
            state.documents.insert(uri.to_string(), text.to_string());
            publish(state, uri, text)
        }
        "textDocument/didSave" => {
            let Some(uri) = text_document_uri(params) else { return Vec::new() };
            let text = if let Some(t) = params.get("text").and_then(Value::as_str) {
                state.documents.insert(uri.to_string(), t.to_string()); t.to_string()
            } else { document_text(state, uri) };
            publish(state, uri, &text)
        }
        "textDocument/didClose" => {
            let Some(uri) = text_document_uri(params) else { return Vec::new() };
            state.documents.remove(uri);
            state.raw_diagnostics.remove(uri);
            state.published.retain(|_, set| { set.remove(uri); !set.is_empty() });
            if let Some(p) = uri_to_path(uri) {
                state.workspace.reindex_or_remove(Path::new(&p), &state.registry);
            }
            vec![announce(uri, Vec::new())]
        }
        "textDocument/hover" => {
            let Some(uri) = text_document_uri(params) else { return error(id, -32602, "missing uri") };
            let text = document_text(state, uri);
            let refl = reflection_for_uri(state, uri, &text);
            let base = lsp_features::hover(&mut state.workspace, &state.registry, uri, &text, params, refl.as_ref());
            let out = uri_to_path(uri).map(PathBuf::from).filter(|p| is_rbst(p)).map_or(base.clone(), |p| {
                let diags = state.raw_diagnostics.get(uri).map(Vec::as_slice).unwrap_or(&[]);
                status::enrich_hover(base, &p, &text, refl.as_ref(), diags, params)
            });
            response(id, out)
        }
        "textDocument/codeLens" => {
            let Some(uri) = text_document_uri(params) else { return error(id, -32602, "missing uri") };
            let Some(p) = uri_to_path(uri).map(PathBuf::from).filter(|p| is_rbst(p)) else { return response(id, json!([])) };
            let text = document_text(state, uri);
            let refl = reflection_for_uri(state, uri, &text);
            let diags = state.raw_diagnostics.get(uri).map(Vec::as_slice).unwrap_or(&[]);
            response(id, status::code_lenses(&p, &text, refl.as_ref(), diags))
        }
        "textDocument/inlayHint" => {
            let Some(uri) = text_document_uri(params) else { return error(id, -32602, "missing uri") };
            let Some(p) = uri_to_path(uri).map(PathBuf::from).filter(|p| is_rbst(p)) else { return response(id, json!([])) };
            let text = document_text(state, uri);
            let refl = reflection_for_uri(state, uri, &text);
            let diags = state.raw_diagnostics.get(uri).map(Vec::as_slice).unwrap_or(&[]);
            response(id, status::inlay_hints(&p, &text, refl.as_ref(), diags, params))
        }
        "textDocument/definition" => {
            let Some(uri) = text_document_uri(params) else { return error(id, -32602, "missing uri") };
            let text = document_text(state, uri);
            response(id, lsp_features::definition(&mut state.workspace, &state.registry, uri, &text, params))
        }
        "textDocument/completion" => {
            let Some(uri) = text_document_uri(params) else { return error(id, -32602, "missing uri") };
            let text = document_text(state, uri);
            response(id, lsp_features::completion(&mut state.workspace, &state.registry, uri, &text, params))
        }
        "textDocument/documentSymbol" => {
            let Some(uri) = text_document_uri(params) else { return error(id, -32602, "missing uri") };
            let text = state.documents.get(uri).cloned();
            response(id, lsp_features::document_symbol(&mut state.workspace, &state.registry, uri, text.as_deref()))
        }
        "textDocument/semanticTokens/full" => {
            let Some(uri) = text_document_uri(params) else { return error(id, -32602, "missing uri") };
            let Some(p) = uri_to_path(uri) else { return response(id, json!({ "data": [] })) };
            let text = document_text(state, uri);
            response(id, lsp_features::semantic_tokens_full(Path::new(&p), &text))
        }
        "textDocument/codeAction" => {
            let Some(uri) = text_document_uri(params) else { return error(id, -32602, "missing uri") };
            let text = document_text(state, uri);
            let diags = state.raw_diagnostics.get(uri).map(Vec::as_slice).unwrap_or(&[]);
            response(id, lsp_features::code_actions(uri, &text, diags, params))
        }
        "textDocument/formatting" => {
            let Some(uri) = text_document_uri(params) else { return error(id, -32602, "missing uri") };
            let Some(p) = uri_to_path(uri) else { return response(id, json!([])) };
            let text = document_text(state, uri);
            response(id, lsp_features::format_document(Path::new(&p), &text))
        }
        "workspace/symbol" => {
            let query = params.get("query").and_then(Value::as_str).unwrap_or("");
            response(id, lsp_features::workspace_symbol(&mut state.workspace, &state.registry, query))
        }
        "" if id.is_some() => error(id, -32600, "invalid request"),
        _ => match id {
            Some(_) => error(msg.get("id").cloned(), -32601, &format!("method not found: {method}")),
            None => Vec::new(),
        },
    }
}

/// Read one Content-Length framed JSON-RPC message. Ok(None) is EOF; Ok(Some(Err))
/// is a malformed JSON body the loop answers with -32700 and keeps serving.
pub fn read_lsp_frame<R: BufRead>(reader: &mut R) -> Result<Option<Result<Value, String>>, String> {
    let (mut content_length, mut saw_header) = (None, false);
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line).map_err(|e| format!("lsp read header error: {e}"))? == 0 { return Ok(None); }
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() {
            if saw_header { break; }
            continue;
        }
        saw_header = true;
        if let Some((k, v)) = trimmed.split_once(':') {
            if k.trim().eq_ignore_ascii_case("content-length") {
                let len = v.trim().parse::<usize>().map_err(|_| format!("invalid Content-Length: '{trimmed}'"))?;
                if len > MAX_LSP_FRAME_BYTES { return Err(format!("LSP frame size {len} exceeds limit")); }
                content_length = Some(len);
            }
        }
    }
    let len = content_length.ok_or_else(|| "missing Content-Length header".to_string())?;
    let mut body = vec![0u8; len];
    reader.read_exact(&mut body).map_err(|e| format!("lsp read body error: {e}"))?;
    Ok(Some(serde_json::from_slice(&body).map_err(|e| format!("lsp JSON parse error: {e}"))))
}

/// Write one Content-Length framed JSON-RPC message.
pub fn write_lsp_frame<W: Write>(writer: &mut W, msg: &Value) -> Result<(), String> {
    let body = serde_json::to_string(msg).map_err(|e| format!("lsp JSON serialize error: {e}"))?;
    write!(writer, "Content-Length: {}\r\n\r\n{body}", body.len()).map_err(|e| format!("lsp write error: {e}"))?;
    writer.flush().map_err(|e| format!("lsp flush error: {e}"))
}

fn run_lsp_loop<R: BufRead, W: Write>(mut reader: R, mut writer: W) -> Result<Option<i32>, String> {
    let mut state = LspState::new();
    loop {
        match read_lsp_frame(&mut reader)? {
            None => break,
            Some(Ok(msg)) => {
                for out in process_lsp_message(&mut state, &msg) { write_lsp_frame(&mut writer, &out)?; }
            }
            Some(Err(err)) => {
                let reply = json!({ "jsonrpc": "2.0", "id": Value::Null, "error": { "code": -32700, "message": err } });
                write_lsp_frame(&mut writer, &reply)?;
            }
        }
        if let LspPhase::Exited(code) = state.phase { return Ok(Some(code)); }
    }
    Ok(match state.phase { LspPhase::Exited(code) => Some(code), _ => None })
}

/// Entrypoint for r2r lsp: speaks JSON-RPC 2.0 over stdin/stdout with zero external crates.
pub fn run_lsp_stdio() -> Result<String, String> {
    let (stdin, stdout) = (io::stdin(), io::stdout());
    let code = run_lsp_loop(stdin.lock(), stdout.lock())?.unwrap_or(0);
    std::process::exit(code);
}

#[cfg(test)]
mod tests {
    use super::*;
    const FAILING_LAW: &str = "core \"lsp_law\", version: \"0.1.0\" do\n  set :profile, :no_std_core\n  set :rust, :none\n  const :LIM, :u64, 10\n  law :must_be_tiny, cases: 32 do\n    forall :x, :u64, min: 0, max: 500\n    body do |x|\n      x < LIM\n    end\n  end\nend\n";

    #[test]
    fn lsp_lifecycle_diagnostics_and_tier0_law_failure() {
        let mut state = LspState::default();
        let pre = process_lsp_message(&mut state, &json!({"jsonrpc":"2.0","id":0,"method":"textDocument/hover","params":{"textDocument":{"uri":"file:///tmp/a.rbst"},"position":{"line":0,"character":0}}}));
        assert_eq!(pre[0]["error"]["code"], -32002);
        let init = process_lsp_message(&mut state, &json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}));
        assert_eq!(init[0]["result"]["capabilities"]["textDocumentSync"], 1);
        assert!(init[0]["result"]["capabilities"]["semanticTokensProvider"]["legend"]["tokenTypes"].is_array());
        let bad = process_lsp_message(&mut state, &json!({"jsonrpc":"2.0","method":"textDocument/didOpen","params":{"textDocument":{"uri":"file:///tmp/bad.rbst","text":"core \"broken\" do\n  def foo\n"}}}));
        assert!(bad[0]["params"]["diagnostics"][0]["code"].as_str().unwrap().starts_with("E-"));
        let law = process_lsp_message(&mut state, &json!({"jsonrpc":"2.0","method":"textDocument/didOpen","params":{"textDocument":{"uri":"file:///tmp/law.rbst","text":FAILING_LAW}}}));
        let found = law.iter().flat_map(|m| m["params"]["diagnostics"].as_array().cloned().unwrap_or_default()).find(|d| d["code"] == "L-TIER0-LAW").expect("law diagnostic");
        assert_eq!(found["range"]["start"]["line"], 4);
        let closed = process_lsp_message(&mut state, &json!({"jsonrpc":"2.0","method":"textDocument/didClose","params":{"textDocument":{"uri":"file:///tmp/law.rbst"}}}));
        assert!(closed[0]["params"]["diagnostics"].as_array().unwrap().is_empty());
    }

    #[test]
    fn non_rbst_and_non_file_documents_are_ignored_cleanly() {
        let mut state = LspState::default();
        process_lsp_message(&mut state, &json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}));
        let open = process_lsp_message(&mut state, &json!({"jsonrpc":"2.0","method":"textDocument/didOpen","params":{"textDocument":{"uri":"file:///tmp/lib.rs","text":"fn main() {"}}}));
        assert!(open[0]["params"]["diagnostics"].as_array().unwrap().is_empty());
        let hover = process_lsp_message(&mut state, &json!({"jsonrpc":"2.0","id":9,"method":"textDocument/hover","params":{"textDocument":{"uri":"file:///tmp/lib.rs"},"position":{"line":0,"character":0}}}));
        assert!(hover[0]["result"].is_null());
        let untitled = process_lsp_message(&mut state, &json!({"jsonrpc":"2.0","id":10,"method":"textDocument/hover","params":{"textDocument":{"uri":"untitled:scratch.rbst"},"position":{"line":0,"character":0}}}));
        assert!(untitled[0]["result"].is_null());
    }

    #[test]
    fn lsp_framing_roundtrip_and_uri_codec() {
        let mut wire = Vec::new();
        for m in [json!({"jsonrpc":"2.0","id":7,"method":"initialize","params":{}}), json!({"jsonrpc":"2.0","id":8,"method":"shutdown"}), json!({"jsonrpc":"2.0","method":"exit"})] {
            write_lsp_frame(&mut wire, &m).unwrap();
        }
        let mut out = Vec::new();
        assert_eq!(run_lsp_loop(io::Cursor::new(wire), &mut out).unwrap(), Some(0));
        let mut reader = io::Cursor::new(out);
        assert_eq!(read_lsp_frame(&mut reader).unwrap().unwrap().unwrap()["id"], 7);
        assert_eq!(path_to_uri("/tmp/my app/cafe.rbst"), "file:///tmp/my%20app/cafe.rbst");
        assert_eq!(uri_to_path("file:///tmp/my%20app/caf%C3%A9.rbst").as_deref(), Some("/tmp/my app/café.rbst"));
        assert_eq!(lsp_codec::uri_to_path_lossy("untitled:none"), "");
        let tok = lsp_codec::SemanticToken { line: 0, start_utf16: 2, len_utf16: 3, token_type: 0, modifiers: 0 };
        assert_eq!(lsp_codec::decode_semantic_tokens(&lsp_codec::encode_semantic_tokens(&[tok])), vec![tok]);
    }

    #[test]
    fn malformed_json_answers_with_parse_error() {
        let body = b"{not json";
        let wire = format!("Content-Length: {}\r\n\r\n{}", body.len(), String::from_utf8_lossy(body));
        let mut out = Vec::new();
        assert_eq!(run_lsp_loop(io::Cursor::new(wire.into_bytes()), &mut out).unwrap(), None);
        let mut reader = io::Cursor::new(out);
        assert_eq!(read_lsp_frame(&mut reader).unwrap().unwrap().unwrap()["error"]["code"], -32700);
    }
}
