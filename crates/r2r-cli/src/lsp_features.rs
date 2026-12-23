#![forbid(unsafe_code)]

//! LSP request handlers: hover, definition, completion, document/workspace symbols,
//! and semantic tokens derived from the Prism AST and cached workspace index.

use super::lsp_codec::{
    encode_semantic_tokens, span_to_lsp_range, utf16_col_to_utf8, utf8_col_to_utf16,
    SemanticToken, SEMANTIC_TOKEN_TYPES,
};
use super::lsp_workspace::{
    classify_source, domain_for_root, is_rbst, path_to_uri, symbol_at, symbols_in_source,
    uri_to_path, FileKind, Symbol, Workspace,
};
use r2r_core::{Diagnostic, DomainRegistry, ReflectionTable};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

/// The capabilities advertised by initialize.
pub fn capabilities() -> Value {
    json!({
        "textDocumentSync": 1,
        "hoverProvider": true,
        "definitionProvider": true,
        "completionProvider": { "triggerCharacters": [".", ":", "\"", "'"] },
        "documentSymbolProvider": true,
        "workspaceSymbolProvider": true,
        "codeActionProvider": true,
        "documentFormattingProvider": true,
        "semanticTokensProvider": {
            "legend": { "tokenTypes": SEMANTIC_TOKEN_TYPES, "tokenModifiers": [] },
            "full": true
        }
    })
}

fn lsp_range_json(r: (u32, u32, u32, u32)) -> Value {
    json!({ "start": { "line": r.0, "character": r.1 }, "end": { "line": r.2, "character": r.3 } })
}

fn zero_range() -> Value { lsp_range_json((0, 0, 0, 0)) }

fn location(path: &Path, range: Option<(u32, u32, u32, u32)>) -> Value {
    json!({ "uri": path_to_uri(&path.to_string_lossy()), "range": range.map(lsp_range_json).unwrap_or_else(zero_range) })
}

fn kind_label(kind: u32) -> &'static str {
    match kind {
        1 => "file",
        2 => "module",
        3 => "namespace",
        5 => "class",
        6 => "route",
        8 => "field",
        12 => "function",
        14 => "constant",
        23 => "struct",
        _ => "declaration",
    }
}

fn line_at(text: &str, line_one_based: u32) -> Option<&str> {
    text.split('\n').nth(line_one_based.saturating_sub(1) as usize).map(|l| l.strip_suffix('\r').unwrap_or(l))
}

/// Convert LSP 0-based (line, UTF-16 character) to 1-based (line, UTF-8 char column).
fn position(text: &str, params: &Value) -> (u32, u32) {
    let at = params.get("position");
    let line0 = at.and_then(|p| p.get("line")).and_then(Value::as_u64).unwrap_or(0) as u32;
    let ch_u16 = at.and_then(|p| p.get("character")).and_then(Value::as_u64).unwrap_or(0) as u32;
    let line_str = line_at(text, line0 + 1).unwrap_or("");
    let ch_utf8 = utf16_col_to_utf8(line_str, ch_u16) as u32;
    (line0 + 1, ch_utf8 + 1)
}

fn doc_symbol(s: &Symbol) -> Value {
    json!({
        "name": s.name,
        "detail": s.detail,
        "kind": s.kind,
        "range": lsp_range_json(s.lsp_range),
        "selectionRange": lsp_range_json(s.lsp_selection),
        "children": []
    })
}

fn build_tree(symbols: &[Symbol], start: usize, depth: u32) -> (Vec<Value>, usize) {
    let (mut out, mut idx) = (Vec::new(), start);
    while idx < symbols.len() {
        if symbols[idx].depth < depth { break; }
        if symbols[idx].depth > depth { idx += 1; continue; }
        let mut node = doc_symbol(&symbols[idx]);
        let (children, next) = build_tree(symbols, idx + 1, depth + 1);
        node["children"] = Value::Array(children);
        out.push(node);
        idx = next;
    }
    (out, idx)
}

fn nest(symbols: &[Symbol]) -> Value {
    Value::Array(build_tree(symbols, 0, 0).0)
}

/// textDocument/documentSymbol. A directory URI lists top-level declarations
/// of every .rbst file in it; a file URI returns one hierarchical tree.
pub fn document_symbol(ws: &mut Workspace, registry: &DomainRegistry, uri: &str, text: Option<&str>) -> Value {
    let Some(path_str) = uri_to_path(uri) else { return Value::Array(Vec::new()); };
    let path = PathBuf::from(path_str);
    if path.is_dir() {
        let mut files: Vec<PathBuf> = std::fs::read_dir(&path)
            .map(|rd| rd.flatten().map(|e| e.path()).filter(|p| is_rbst(p)).collect())
            .unwrap_or_default();
        files.sort();
        let mut items = Vec::new();
        for file in files {
            let Ok(source) = std::fs::read_to_string(&file) else { continue };
            for symbol in symbols_in_source(&file, &source).into_iter().filter(|s| s.depth == 0) {
                items.push(json!({
                    "name": symbol.name,
                    "kind": symbol.kind,
                    "containerName": "",
                    "location": location(&file, Some(span_to_lsp_range(&source, &symbol.range)))
                }));
            }
            if items.len() > 500 { break; }
        }
        return Value::Array(items);
    }
    if !is_rbst(&path) { return Value::Array(Vec::new()); }
    let owned;
    let source = match text {
        Some(t) => t,
        None => match std::fs::read_to_string(&path) {
            Ok(t) => { owned = t; owned.as_str() }
            Err(_) => return Value::Array(Vec::new()),
        },
    };
    ws.ensure_file(&path, registry);
    nest(&symbols_in_source(&path, source))
}

fn word_at(text: &str, line: u32, ch: u32) -> Option<String> {
    let source_line = line_at(text, line)?;
    let chars: Vec<char> = source_line.chars().collect();
    if chars.is_empty() { return None; }
    let is_word = |c: char| c.is_alphanumeric() || matches!(c, '_' | '?' | '!' | '@' | '$' | '.' | ':');
    let mut idx = (ch.saturating_sub(1) as usize).min(chars.len().saturating_sub(1));
    if !is_word(chars[idx]) && idx > 0 && is_word(chars[idx - 1]) { idx -= 1; }
    if !is_word(chars[idx]) { return None; }
    let (mut start, mut end) = (idx, idx);
    while start > 0 && is_word(chars[start - 1]) { start -= 1; }
    while end + 1 < chars.len() && is_word(chars[end + 1]) { end += 1; }
    let word: String = chars[start..=end].iter().collect();
    let cleaned = word.trim_start_matches(':').trim_end_matches('.');
    (!cleaned.is_empty()).then(|| cleaned.to_string())
}

fn quoted_at(line: &str, ch: u32) -> Option<String> {
    let chars: Vec<char> = line.chars().collect();
    let target = ch.saturating_sub(1) as usize;
    let mut start: Option<(char, usize)> = None;
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        if c == '\\' && start.is_some() { i += 2; continue; }
        if c == '"' || c == '\'' {
            match start {
                None => start = Some((c, i)),
                Some((q, s)) if q == c => {
                    if target >= s && target <= i { return Some(chars[s + 1..i].iter().collect()); }
                    start = None;
                }
                Some(_) => {}
            }
        }
        i += 1;
    }
    match start {
        Some((_, s)) if target >= s => Some(String::new()),
        _ => None,
    }
}

fn card(symbol: &Symbol) -> Value {
    let value = format!("### {}\n\n{} declared in {} (line {}).\n\n    {}\n", symbol.detail, kind_label(symbol.kind), symbol.path.display(), symbol.range.line, symbol.detail);
    json!({ "contents": { "kind": "markdown", "value": value } })
}

fn reflection_note(table: Option<&ReflectionTable>, name: &str) -> Option<String> {
    let table = table?;
    if let Some(t) = table.types.iter().find(|t| t.name == name) {
        return Some(format!("reflected {} with {} field(s)", t.kind, t.fields.len()));
    }
    if let Some(e) = table.entrypoints.iter().find(|e| e.name == name) {
        return Some(format!("reflected entrypoint ({}, returns {})", e.kind, e.return_type));
    }
    if let Some(h) = table.helpers.iter().find(|h| h.name == name) {
        return Some(format!("reflected helper with {} parameter(s)", h.params.len()));
    }
    None
}

/// Built-in documentation for root and common DSL keywords.
fn keyword_doc(word: &str) -> Option<(&'static str, &'static str)> {
    Some(match word.trim_start_matches(':') {
        "application" => ("application", "Root web application: settings, routes, controllers, packs, and fragments loaded with use_dsl."),
        "server" => ("server", "Root web server unit combining HTTP routing, middleware, views, SQL, and background jobs."),
        "http" => ("http", "Root HTTP router and endpoint unit compiled by r2r-hyper."),
        "middleware" => ("middleware", "Root Tower middleware stack unit compiled by r2r-tower."),
        "views" => ("views", "Root HTML template and layout unit compiled by r2r-html."),
        "sql" => ("sql", "Root typed SQL query and migration unit compiled by r2r-sql."),
        "jobs" => ("jobs", "Root background job and cron worker unit compiled by r2r-jobs."),
        "ui" => ("ui", "Root GPUI desktop UI unit with state, actions, views, and require_relative fragments."),
        "tui" => ("tui", "Root Ratatui terminal UI unit with state, keybindings, views, and fragments."),
        "cli" => ("cli", "Root CLI binary unit compiled by r2r-clap with typed args, commands, and laws."),
        "mcp" => ("mcp", "Root Model Context Protocol server unit compiled by r2r-rmcp."),
        "slm" => ("slm", "Root small language model architecture, training, and inference unit compiled by r2r-slm."),
        "core" => ("core", "Root zero_core pure verified kernel with Tier-0 laws and Kani harnesses."),
        "laws" => ("laws", "Root idiomatic Ruby verification unit with typed defs, structs, and Tier-0/Lean/Kani laws."),
        "temporal" => ("temporal", "Root calendar/duration/recurrence unit compiled by r2r-jiff."),
        "shader" => ("shader", "Root WGSL/GLSL GPU shader unit compiled by r2r-glsl."),
        "video" => ("video", "Root deterministic video/animation frame unit compiled by r2r-fframes."),
        "audio" => ("audio", "Root real-time audio graph and synth unit compiled by r2r-audio."),
        "midi" => ("midi", "Root MIDI routing and event unit compiled by r2r-midir."),
        "dsp" => ("dsp", "Root zero-allocation DSP filter and oscillator unit compiled by r2r-dsp."),
        "nsh" => ("nsh", "Root Neural Shader / reactive canvas UI unit compiled by r2r-nsh."),
        "compose" => ("compose :name", "A multi-part program: shapes, parts (dsl: or external:), output wiring, and laws."),
        "pack" => ("pack :name", "A bounded module of routes, controllers, models, and services. Declares owns_tables, depends_on, and exports."),
        "controller" => ("controller ::Name", "Groups actions (def blocks) under a route prefix; supports before_action guards and params contracts."),
        "scope" => ("scope \"/prefix\"", "Groups nested routes under a path prefix or middleware pipeline."),
        "namespace" => ("namespace :name", "Namespaces routes and controller modules under a shared prefix."),
        "get" | "post" | "put" | "patch" | "delete" => ("route verb \"/path\"", "Declares an HTTP route handler bound to a controller action or inline block."),
        "render" => ("render :target", "Renders an HTML view, partial, JSON payload, or plain text response."),
        "partial" => ("partial :name", "Declares or renders a reusable view partial fragment."),
        "serializer" => ("serializer :Name", "Declares a typed JSON serialization projection for a model or record."),
        "resources" => ("resources :name", "Declares REST routes for a resource, optionally nested and filtered with only:."),
        "before_action" => ("before_action :method, only:", "Runs a guard method before the listed controller actions."),
        "layout_locals" => ("layout_locals", "Values exposed to the controller layout at render time."),
        "model" => ("model :Name", "Persisted record bound to a table, with typed fields and query helpers."),
        "table" => ("table :name", "Declares a typed SQL table schema and column constraints."),
        "record" => ("record :Name", "Declares an immutable typed data record with named fields."),
        "params" => ("params :Name do", "A typed request contract: field declarations with in: :path, :query, or :form."),
        "query" => ("query :Name", "A named, typed database read returning records or scalars."),
        "execute" => ("execute :Name", "A named, typed database write."),
        "service" => ("service :Name", "A callable unit with input/output contracts inside a pack."),
        "interactor" => ("interactor :Name", "A pack-scoped service that composes steps with explicit effects."),
        "organizer" => ("organizer :Name", "A service that coordinates other services and interactors."),
        "channel" => ("channel :name", "A websocket or pub/sub channel with typed message shapes."),
        "web_push" => ("web_push :name", "Browser push subscription endpoint and payload contract."),
        "webhook" => ("webhook :name", "An inbound HTTP callback with signature verification."),
        "job" => ("job :Name", "Declares an asynchronous background job with typed arguments."),
        "cron" => ("cron \"expr\"", "Schedules a recurring background job using a cron expression."),
        "mailer" => ("mailer :Name", "Declares a transactional email template and delivery action."),
        "law" => ("law :name, cases:", "A Tier-0 property law evaluated with bounded fuel; failures become L-TIER0-LAW diagnostics."),
        "shape" => ("shape :Name", "Declares a shared cross-part data contract in a compose unit."),
        "shapes" => ("shapes \"path.rbst\"", "Imports shared shape definitions from an external .rbst file."),
        "part" => ("part :name, dsl: :domain", "One member of a composed program, with an optional file path or external command."),
        "output" => ("output :binary", "Declares the composed build artifact target and entry part."),
        "entry" => ("entry :part_name", "Selects the primary entry part for a compose output artifact."),
        "resolve" => ("resolve :op", "Wires an operation handler or cross-part invocation."),
        "takes" => ("takes :Name", "Declares the typed input shape accepted by a compose operation."),
        "connect" => ("connect :from, to: :to, over: :direct", "Wires two composed parts over direct calls, LSP links, or MCP transports."),
        "telemetry" => ("telemetry", "Logging, metrics, and tracing configuration for an application or part."),
        "auth" => ("auth", "Authentication strategy, session or token handling, and protected scopes."),
        "database" => ("database :engine, url", "Selects a database engine and connection string for the unit."),
        "tool" => ("tool :name, params: :Params", "An MCP tool: typed params, description, and a body block."),
        "action" => ("action :name do", "A UI state transition handler."),
        "state" => ("state do", "A UI state block containing fields with defaults and bindings."),
        "view" => ("view :Name do", "A UI view or a web view template."),
        "field" => ("field :name, :type", "A typed field on a params, state, model, or record declaration."),
        "use_dsl" => ("use_dsl \"path.rbst\"", "Loads a fragment, pack, or controller file relative to the application root."),
        "require_relative" => ("require_relative \"path\"", "Loads a UI fragment relative to the current file; globs are allowed."),
        "schema" => ("schema \"schema.sql\"", "Attaches an external schema file used to hydrate tables."),
        "rust_file" => ("rust_file \"path.rs\"", "Attaches an explicit Rust helper file (disallowed under set :rust, :none)."),
        "set" => ("set :key, value", "A compile-time setting (profile, rust target, port, and so on)."),
        _ => return None,
    })
}

/// textDocument/hover.
pub fn hover(
    ws: &mut Workspace,
    registry: &DomainRegistry,
    uri: &str,
    text: &str,
    params: &Value,
    reflection: Option<&ReflectionTable>,
) -> Value {
    let Some(path_str) = uri_to_path(uri) else { return Value::Null; };
    let path = PathBuf::from(path_str);
    if !is_rbst(&path) { return Value::Null; }
    let (line, ch) = position(text, params);
    let symbols = symbols_in_source(&path, text);
    if let Some(symbol) = symbol_at(&symbols, line, ch) {
        let mut value = card(symbol);
        if let Some(note) = reflection_note(reflection, &symbol.name) {
            let md = format!("{}\n\n{}", value["contents"]["value"].as_str().unwrap_or(""), note);
            value["contents"]["value"] = Value::String(md);
        }
        return value;
    }
    let Some(word) = word_at(text, line, ch) else { return Value::Null };
    if let Some((label, doc)) = keyword_doc(&word) {
        return json!({ "contents": { "kind": "markdown", "value": format!("### {label}\n\n{doc}") } });
    }
    ws.ensure_file(&path, registry);
    if let Some(symbol) = ws.find_symbol(&word, &path, registry) { return card(&symbol); }
    Value::Null
}

fn link_keyword(line: &str) -> bool {
    let trimmed = line.trim_start();
    ["use_dsl", "require_relative", "schema", "shapes", "rust_file", "part"]
        .iter()
        .any(|k| trimmed.starts_with(k))
}

/// textDocument/definition.
pub fn definition(ws: &mut Workspace, registry: &DomainRegistry, uri: &str, text: &str, params: &Value) -> Value {
    let Some(path_str) = uri_to_path(uri) else { return Value::Null; };
    let path = PathBuf::from(path_str);
    if !is_rbst(&path) { return Value::Null; }
    let (line, ch) = position(text, params);
    if let Some(source_line) = line_at(text, line) {
        if link_keyword(source_line) {
            if let Some(rel) = quoted_at(source_line, ch) {
                if let Some(target) = ws.resolve_link(&path, &rel) {
                    return location(&target, None);
                }
            }
        }
    }
    let Some(word) = word_at(text, line, ch) else { return Value::Null };
    let local = symbols_in_source(&path, text);
    if let Some(symbol) = local.iter().find(|s| s.name == word && !s.contains(line, ch)) {
        return location(&path, Some(symbol.lsp_range));
    }
    ws.ensure_file(&path, registry);
    if let Some(symbol) = ws.find_symbol(&word, &path, registry) {
        return location(&symbol.path, Some(symbol.lsp_range));
    }
    if let Some(tail) = word.rsplit('.').next().filter(|t| *t != word) {
        if let Some(symbol) = ws.find_symbol(tail, &path, registry) {
            return location(&symbol.path, Some(symbol.lsp_range));
        }
    }
    Value::Null
}

fn domain_keywords(domain: &str) -> &'static [&'static str] {
    match domain {
        "web" => &[
            "application", "server", "http", "middleware", "views", "sql", "jobs", "use_dsl",
            "pack", "controller", "params", "resources", "resource", "scope", "namespace",
            "get", "post", "put", "patch", "delete", "render", "view", "layout", "partial",
            "model", "query", "execute", "serializer", "record", "table", "schema", "service",
            "interactor", "organizer", "channel", "web_push", "webhook", "job", "cron",
            "mailer", "before_action", "auth", "database", "telemetry", "set",
        ],
        "ui" | "gpu" => &[
            "ui", "shader", "nsh", "fragment", "require_relative", "state", "action", "view",
            "text", "button", "column", "row", "stack", "field", "binding", "key", "on", "theme",
            "uniform", "kernel", "render", "set",
        ],
        "terminal" | "cli" | "tui" => &[
            "cli", "tui", "fragment", "require_relative", "args", "arg", "option", "flag",
            "command", "run", "state", "action", "view", "key", "law", "set",
        ],
        "ai" | "mcp" | "slm" => &[
            "mcp", "slm", "params", "field", "tool", "body", "transport", "resource", "prompt",
            "logging", "elicitation", "model", "layer", "config", "train", "law", "set",
        ],
        "audio" => &[
            "audio", "midi", "dsp", "graph", "node", "osc", "filter", "gain", "connect",
            "param", "note", "channel", "law", "set",
        ],
        "video" => &[
            "video", "scene", "clip", "layer", "timeline", "fps", "width", "height", "render", "set",
        ],
        "compose" => &[
            "compose", "shape", "shapes", "field", "part", "output", "entry", "connect",
            "resolve", "takes", "operation", "over", "telemetry", "law",
        ],
        "core" | "laws" => &[
            "core", "laws", "temporal", "set", "const", "law", "forall", "body", "def", "fn",
            "struct", "enum", "newtype", "sig", "pure", "use", "assert",
        ],
        _ => &["application", "fragment", "use_dsl", "require_relative", "part", "schema", "params", "def"],
    }
}

/// textDocument/completion.
pub fn completion(
    ws: &mut Workspace,
    registry: &DomainRegistry,
    uri: &str,
    text: &str,
    params: &Value,
) -> Value {
    let Some(path_str) = uri_to_path(uri) else {
        return json!({ "isIncomplete": false, "items": [] });
    };
    let path = PathBuf::from(path_str);
    if !is_rbst(&path) { return json!({ "isIncomplete": false, "items": [] }); }
    let (line, ch) = position(text, params);
    let domain = match classify_source(text, registry) {
        FileKind::Root(root) => domain_for_root(&root, registry).to_string(),
        FileKind::Fragment(d) => d,
        FileKind::Pack => "web".to_string(),
        _ => "generic".to_string(),
    };
    let mut items: BTreeMap<String, Value> = BTreeMap::new();
    if let Some(source_line) = line_at(text, line) {
        if link_keyword(source_line) && quoted_at(source_line, ch).is_some() {
            for rel in ws.relative_rbst_paths(&path, registry) {
                items.entry(rel.clone()).or_insert_with(|| {
                    json!({ "label": rel, "kind": 17, "detail": "fragment path" })
                });
            }
        }
    }
    for keyword in domain_keywords(&domain) {
        items.entry((*keyword).to_string()).or_insert_with(|| {
            json!({ "label": keyword, "kind": 14, "detail": format!("r2r {domain} keyword") })
        });
    }
    ws.ensure_file(&path, registry);
    for symbol in ws.symbols_matching("", registry).into_iter().take(120) {
        items.entry(symbol.name.clone()).or_insert_with(|| {
            json!({ "label": symbol.name, "kind": symbol.kind, "detail": symbol.detail })
        });
    }
    json!({ "isIncomplete": false, "items": items.into_values().collect::<Vec<_>>() })
}

/// workspace/symbol.
pub fn workspace_symbol(ws: &mut Workspace, registry: &DomainRegistry, query: &str) -> Value {
    let items: Vec<Value> = ws
        .symbols_matching(query, registry)
        .into_iter()
        .take(500)
        .map(|s| {
            json!({
                "name": s.name,
                "kind": s.kind,
                "containerName": "",
                "location": location(&s.path, Some(s.lsp_range))
            })
        })
        .collect();
    Value::Array(items)
}

fn is_dsl_keyword(tok: &str) -> bool {
    matches!(
        tok,
        "do" | "end" | "def" | "if" | "elsif" | "else" | "unless" | "case" | "when" | "while"
            | "for" | "return" | "yield" | "true" | "false" | "nil" | "and" | "or" | "not" | "in"
            | "module" | "class" | "struct" | "enum" | "newtype" | "fn" | "let" | "mut" | "set"
            | "use_dsl" | "require_relative" | "fragment" | "pack" | "application" | "server"
            | "compose" | "part" | "connect" | "ui" | "tui" | "mcp" | "core" | "cli" | "sql"
            | "views" | "http" | "middleware" | "jobs" | "shader" | "video" | "audio" | "midi"
            | "dsp" | "temporal" | "nsh" | "slm" | "laws" | "law" | "forall" | "body" | "field"
            | "params" | "controller" | "model" | "service" | "action" | "state" | "view" | "tool"
            | "shape" | "shapes" | "output" | "entry" | "resolve" | "takes" | "schema" | "rust_file"
            | "const" | "scope" | "namespace" | "get" | "post" | "put" | "patch" | "delete"
            | "render" | "partial" | "serializer" | "job" | "cron" | "mailer" | "table" | "record"
    )
}

fn push_sem_tok(out: &mut Vec<SemanticToken>, line_str: &str, line_idx: u32, bs: usize, be: usize, ty: u32) {
    let start_c = line_str[..bs].chars().count();
    let end_c = line_str[..be].chars().count();
    let start_utf16 = utf8_col_to_utf16(line_str, start_c);
    let end_utf16 = utf8_col_to_utf16(line_str, end_c);
    let len_utf16 = end_utf16.saturating_sub(start_utf16);
    if len_utf16 > 0 {
        out.push(SemanticToken { line: line_idx, start_utf16, len_utf16, token_type: ty, modifiers: 0 });
    }
}

/// textDocument/semanticTokens/full.
pub fn semantic_tokens_full(path: &Path, source: &str) -> Value {
    if !is_rbst(path) { return json!({ "data": [] }); }
    let mut tokens = Vec::new();
    for (line_idx, raw_line) in source.split('\n').enumerate() {
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        let line_u32 = u32::try_from(line_idx).unwrap_or(u32::MAX);
        let b = line.as_bytes();
        let mut i = 0usize;
        let mut after_def = false;
        while i < b.len() {
            if b[i].is_ascii_whitespace() { i += 1; continue; }
            if b[i] == b'#' {
                push_sem_tok(&mut tokens, line, line_u32, i, b.len(), 6);
                break;
            }
            if b[i] == b'"' || b[i] == b'\'' {
                let q = b[i];
                let start = i;
                i += 1;
                while i < b.len() {
                    if b[i] == b'\\' && i + 1 < b.len() { i += 1 + line[i + 1..].chars().next().map(char::len_utf8).unwrap_or(1); continue; }
                    if b[i] == q { i += 1; break; }
                    i += 1;
                }
                push_sem_tok(&mut tokens, line, line_u32, start, i, 4);
                continue;
            }
            if b[i] == b':' && i + 1 < b.len() && b[i + 1] != b':' && (b[i + 1].is_ascii_alphabetic() || b[i + 1] == b'_') {
                let start = i;
                i += 1;
                while i < b.len() && (b[i].is_ascii_alphanumeric() || b[i] == b'_') { i += 1; }
                push_sem_tok(&mut tokens, line, line_u32, start, i, 8);
                continue;
            }
            if b[i].is_ascii_digit() {
                let start = i;
                while i < b.len() && (b[i].is_ascii_alphanumeric() || b[i] == b'_' || b[i] == b'.') { i += 1; }
                push_sem_tok(&mut tokens, line, line_u32, start, i, 5);
                continue;
            }
            if b[i].is_ascii_alphabetic() || b[i] == b'_' {
                let start = i;
                while i < b.len() && (b[i].is_ascii_alphanumeric() || b[i] == b'_' || b[i] == b'?' || b[i] == b'!') { i += 1; }
                let ident = &line[start..i];
                let is_kw_label = i < b.len() && b[i] == b':' && (i + 1 >= b.len() || b[i + 1] != b':');
                if is_kw_label {
                    i += 1;
                    push_sem_tok(&mut tokens, line, line_u32, start, i, 8);
                    after_def = false;
                } else if after_def {
                    push_sem_tok(&mut tokens, line, line_u32, start, i, 2);
                    after_def = false;
                } else if is_dsl_keyword(ident) {
                    push_sem_tok(&mut tokens, line, line_u32, start, i, 0);
                    after_def = ident == "def" || ident == "fn";
                } else if ident.chars().next().is_some_and(|c| c.is_ascii_uppercase()) {
                    push_sem_tok(&mut tokens, line, line_u32, start, i, 1);
                } else if b[i..].iter().take_while(|&&c| c == b' ').count() > 0 || b.get(i) == Some(&b'(') {
                    push_sem_tok(&mut tokens, line, line_u32, start, i, 2);
                } else {
                    push_sem_tok(&mut tokens, line, line_u32, start, i, 3);
                }
                continue;
            }
            if matches!(b[i], b'=' | b'!' | b'<' | b'>' | b'+' | b'-' | b'*' | b'/' | b'%' | b'&' | b'|' | b'^' | b':') {
                let start = i;
                i += 1;
                if i < b.len() && matches!(b[i], b'=' | b'>' | b'&' | b'|' | b':') { i += 1; }
                push_sem_tok(&mut tokens, line, line_u32, start, i, 7);
                continue;
            }
            let ch_len = line[i..].chars().next().map(char::len_utf8).unwrap_or(1);
            i += ch_len;
        }
    }
    json!({ "data": encode_semantic_tokens(&tokens) })
}


/// textDocument/codeAction: expose structured `Diagnostic::fixes` as LSP quickfixes.
pub fn code_actions(uri: &str, src: &str, diags: &[Diagnostic], params: &Value) -> Value {
    let req_range = params.get("range").map(|r| {
        let p = |k, f| r.get(k).and_then(|v| v.get(f)).and_then(Value::as_u64).unwrap_or(0) as u32;
        (p("start", "line"), p("start", "character"), p("end", "line"), p("end", "character"))
    });
    let mut actions = Vec::new();
    for d in diags {
        let d_range = d.span.as_ref().map(|s| span_to_lsp_range(src, s));
        for fix in &d.fixes {
            let f_range = span_to_lsp_range(src, &fix.span);
            let ov = |a: (u32,u32,u32,u32), b: (u32,u32,u32,u32)| (a.0, a.1) <= (b.2, b.3) && (b.0, b.1) <= (a.2, a.3);
            let matches = req_range.is_none_or(|rr| ov(f_range, rr) || d_range.is_some_and(|dr| ov(dr, rr)));
            if !matches { continue; }
            actions.push(json!({ "title": fix.label, "kind": "quickfix", "edit": { "changes": { uri: [{ "range": lsp_range_json(f_range), "newText": fix.replacement }] } } }));
        }
    }
    Value::Array(actions)
}

/// textDocument/formatting: format `.rbst` source via `r2r_core::format_rbst`.
pub fn format_document(path: &Path, src: &str) -> Value {
    if !is_rbst(path) { return json!([]); }
    let Ok(formatted) = r2r_core::format_rbst(&path.display().to_string(), src) else { return json!([]); };
    if formatted == src { return json!([]); }
    let lines: Vec<&str> = src.split('\n').collect();
    let end_line = u32::try_from(lines.len().saturating_sub(1)).unwrap_or(u32::MAX);
    let last = lines.last().copied().unwrap_or("").strip_suffix('\r').unwrap_or(lines.last().copied().unwrap_or(""));
    let end_col = utf8_col_to_utf16(last, last.chars().count());
    json!([{ "range": lsp_range_json((0, 0, end_line, end_col)), "newText": formatted }])
}
