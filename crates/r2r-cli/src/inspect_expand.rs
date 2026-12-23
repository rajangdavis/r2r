#![forbid(unsafe_code)]

//! Scoped cursor introspection (`r2r inspect --at`), macro/DSL expansion
//! (`r2r expand`), and canonical formatting (`r2r fmt`).

use crate::lsp::lsp_codec::utf8_col_to_utf16;
use crate::lsp::lsp_features;
use crate::lsp::lsp_workspace::{
    is_rbst, links_in_source, path_to_uri, symbol_at, symbols_in_source, Workspace,
};
use crate::runtime::{default_registry, default_suite};
use r2r_core::fragments::{FragmentConfig, LoadedSources};
use r2r_core::{infer_pack_from_path, CompilePolicy, DomainRegistry, ReflectionTable};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

const FMT_SKIP_DIRS: &[&str] = &[".git", "target", "build", ".r2r-build", "node_modules"];
const MAX_SNIPPETS: usize = 3;
const MAX_SNIPPET_LINES: usize = 60;

#[derive(Debug, Clone)]
struct EnclosingConstruct {
    kind: String,
    keyword: String,
    name: String,
    start_line: usize,
    end_line: usize,
}

#[derive(Debug, Clone)]
struct RustSnippet {
    file: String,
    start_line: usize,
    end_line: usize,
    code: String,
}

fn parse_at(at: &str) -> Result<(usize, usize), String> {
    let mut parts = at.trim().split(':');
    let (line_s, col_s) = (parts.next().unwrap_or(""), parts.next().unwrap_or(""));
    if parts.next().is_some() || line_s.is_empty() || col_s.is_empty() {
        return Err(format!("invalid --at `{at}`: expected <line>:<col> (1-based positive integers)"));
    }
    let line: usize = line_s.parse().map_err(|_| format!("invalid --at `{at}`: line `{line_s}` is not a positive integer"))?;
    let col: usize = col_s.parse().map_err(|_| format!("invalid --at `{at}`: column `{col_s}` is not a positive integer"))?;
    if line == 0 || col == 0 {
        return Err(format!("invalid --at `{at}`: line and column must be >= 1 (1-based)"));
    }
    Ok((line, col))
}

fn read_source(file: &str) -> Result<String, String> {
    fs::read_to_string(file).map_err(|e| format!("failed to read `{file}`: {e}"))
}

fn line_at_one_based(src: &str, line: usize) -> Option<&str> {
    src.split('\n').nth(line.saturating_sub(1)).map(|l| l.strip_suffix('\r').unwrap_or(l))
}

fn is_ident_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, '_' | '?' | '!')
}

fn word_at_one_based(src: &str, line: usize, col: usize) -> Option<String> {
    let chars: Vec<char> = line_at_one_based(src, line)?.chars().collect();
    if chars.is_empty() { return None; }
    let mut idx = col.saturating_sub(1).min(chars.len() - 1);
    if !is_ident_char(chars[idx]) && idx > 0 && is_ident_char(chars[idx - 1]) { idx -= 1; }
    if !is_ident_char(chars[idx]) { return None; }
    let mut start = idx;
    while start > 0 && is_ident_char(chars[start - 1]) { start -= 1; }
    let mut end = idx + 1;
    while end < chars.len() && is_ident_char(chars[end]) { end += 1; }
    Some(chars[start..end].iter().collect())
}

fn strip_line_comment(line: &str) -> &str {
    let (mut in_s, mut in_d, mut esc) = (false, false, false);
    for (idx, ch) in line.char_indices() {
        if esc { esc = false; continue; }
        if ch == '\\' && (in_s || in_d) { esc = true; continue; }
        if ch == '\'' && !in_d { in_s = !in_s; }
        else if ch == '"' && !in_s { in_d = !in_d; }
        else if ch == '#' && !in_s && !in_d { return &line[..idx]; }
    }
    line
}

fn opens_do_block(code: &str) -> bool {
    let t = code.trim_end();
    if t == "do" || t.ends_with(" do") { return true; }
    t.rfind(" do ").is_some_and(|i| {
        let rest = t[i + 4..].trim();
        rest.starts_with('|') && rest.ends_with('|')
    })
}

fn parse_decl_name(trimmed: &str, kw: &str) -> String {
    let rest = trimmed.get(kw.len()..).unwrap_or("").trim_start();
    let tok = rest.split(|c: char| c.is_whitespace() || matches!(c, '(' | ',' | ';')).next().unwrap_or("");
    let cleaned = tok.trim_matches(|c| matches!(c, '"' | '\'' | ':' | ','));
    if cleaned.is_empty() || cleaned == "do" { kw.to_string() } else { cleaned.to_string() }
}

fn classify_construct_kind(kw: &str) -> &'static str {
    match kw {
        "def" => "def", "class" => "class", "module" => "module",
        "helper" | "fn" => "helper", "law" => "law",
        "command" | "tool" | "get" | "post" | "put" | "patch" | "delete" | "action" | "job" => "entrypoint",
        "args" | "params" | "model" | "record" | "struct" | "shape" | "table" | "enum" => "type",
        "pack" | "controller" | "scope" | "namespace" => "scope",
        _ => "block",
    }
}

fn scan_block_constructs(src: &str) -> Vec<EnclosingConstruct> {
    let mut stack: Vec<Option<(String, String, String, usize)>> = Vec::new();
    let mut out = Vec::new();
    for (idx, raw) in src.split('\n').enumerate() {
        let line_no = idx + 1;
        let code = strip_line_comment(raw.strip_suffix('\r').unwrap_or(raw)).trim();
        if code.is_empty() { continue; }
        let first = code.split(|c: char| c.is_whitespace() || matches!(c, '(' | ';')).next().unwrap_or("");
        if first == "end" {
            if let Some(Some((kind, keyword, name, start_line))) = stack.pop() {
                out.push(EnclosingConstruct { kind, keyword, name, start_line, end_line: line_no });
            }
            continue;
        }
        let inline_end = code.ends_with(" end") || code.ends_with("; end");
        if matches!(first, "def" | "class" | "module") {
            let (name, kind) = (parse_decl_name(code, first), classify_construct_kind(first).to_string());
            if inline_end {
                out.push(EnclosingConstruct { kind, keyword: first.to_string(), name, start_line: line_no, end_line: line_no });
            } else {
                stack.push(Some((kind, first.to_string(), name, line_no)));
            }
        } else if matches!(first, "if" | "unless" | "case" | "while" | "until" | "for" | "begin") {
            if !inline_end { stack.push(None); }
        } else if opens_do_block(code) && !inline_end {
            let (name, kind) = (parse_decl_name(code, first), classify_construct_kind(first).to_string());
            stack.push(Some((kind, first.to_string(), name, line_no)));
        }
    }
    out
}

fn find_enclosing_construct(path: &Path, src: &str, line: usize, col: usize) -> Option<EnclosingConstruct> {
    let mut candidates: Vec<EnclosingConstruct> = Vec::new();
    for sym in symbols_in_source(path, src) {
        if sym.contains(line as u32, col as u32)
            && (sym.range.end_line > sym.range.line || !matches!(sym.keyword.as_str(), "def" | "class" | "module"))
        {
            candidates.push(EnclosingConstruct {
                kind: classify_construct_kind(&sym.keyword).to_string(),
                keyword: sym.keyword, name: sym.name,
                start_line: sym.range.line, end_line: sym.range.end_line,
            });
        }
    }
    for blk in scan_block_constructs(src) {
        if line >= blk.start_line && line <= blk.end_line {
            let dup = candidates.iter().any(|c| c.start_line == blk.start_line && c.end_line == blk.end_line && c.keyword == blk.keyword);
            if !dup { candidates.push(blk); }
        }
    }
    candidates.into_iter().min_by_key(|c| (c.end_line.saturating_sub(c.start_line), usize::MAX - c.start_line))
}

fn unit_effects(table: &ReflectionTable) -> Vec<String> {
    let mut set = BTreeSet::new();
    for e in &table.entrypoints { for eff in &e.effects { set.insert(eff.to_string()); } }
    for h in &table.helpers { for eff in &h.effects { set.insert(eff.to_string()); } }
    for ex in &table.externs { for eff in &ex.effects { set.insert(eff.to_string()); } }
    if set.is_empty() && table.pure_dsl { set.insert("pure".to_string()); }
    set.into_iter().collect()
}

fn matching_reflection_entry(
    table: &ReflectionTable,
    enclosing: Option<&EnclosingConstruct>,
    symbol_name: Option<&str>,
) -> Option<Value> {
    let names: Vec<&str> = [enclosing.map(|e| e.name.as_str()), symbol_name].into_iter().flatten().collect();
    let enc_line = enclosing.map(|e| e.start_line);
    for e in &table.entrypoints {
        if names.contains(&e.name.as_str()) || enc_line == Some(e.line) {
            let sig = format!("{}({}) -> {}", e.name, e.input_type.as_deref().unwrap_or("()"), e.return_type);
            let effects: Vec<String> = e.effects.iter().map(ToString::to_string).collect();
            return Some(json!({ "name": e.name, "kind": e.kind, "signature": sig, "effects": effects, "line": e.line }));
        }
    }
    for h in &table.helpers {
        if names.contains(&h.name.as_str()) || enc_line == Some(h.line) {
            let sig = format!("{}({}) -> {}", h.name, h.params.join(", "), h.return_type);
            let effects: Vec<String> = h.effects.iter().map(ToString::to_string).collect();
            return Some(json!({ "name": h.name, "kind": "helper", "signature": sig, "effects": effects, "line": h.line }));
        }
    }
    for ex in &table.externs {
        if names.contains(&ex.name.as_str()) || enc_line == Some(ex.line) {
            let sig = format!("{}({}) -> {}", ex.name, ex.params.join(", "), ex.return_type);
            let effects: Vec<String> = ex.effects.iter().map(ToString::to_string).collect();
            return Some(json!({ "name": ex.name, "kind": "extern", "signature": sig, "effects": effects, "line": ex.line }));
        }
    }
    for t in &table.types {
        if names.contains(&t.name.as_str()) || enc_line == Some(t.line) {
            let fields: Vec<String> = t.fields.iter().map(|f| format!("{}: {}", f.name, f.dsl_type)).collect();
            return Some(json!({ "name": t.name, "kind": t.kind, "signature": format!("{} {{ {} }}", t.name, fields.join(", ")), "effects": [], "line": t.line }));
        }
    }
    for l in &table.laws {
        if names.contains(&l.name.as_str()) || enc_line == Some(l.line) {
            let effects: Vec<String> = l.target_effects.iter().map(ToString::to_string).collect();
            return Some(json!({ "name": l.name, "kind": "law", "signature": format!("law :{} (cases: {})", l.name, l.cases), "effects": effects, "line": l.line }));
        }
    }
    None
}

/// Cursor-scoped reflection and symbol introspection (`r2r inspect <file> --at <line:col>`).
pub fn run_inspect_at(file: &str, at: &str, format: &str) -> Result<String, String> {
    let (line, col) = parse_at(at)?;
    let src = read_source(file)?;
    let total_lines = src.split('\n').count().max(1);
    if line > total_lines {
        return Err(format!("position {line}:{col} is past end of `{file}` ({total_lines} lines)"));
    }
    let registry = default_registry();
    let unit = registry.check_unit(file, &src, &CompilePolicy::default(), &default_suite()).map_err(|e| e.to_string())?;
    let abs_path = fs::canonicalize(Path::new(file)).unwrap_or_else(|_| PathBuf::from(file));
    let mut ws = Workspace::default();
    ws.adopt_root(&abs_path, &registry);
    ws.index_text(&abs_path, &src, &registry);

    let enclosing = find_enclosing_construct(&abs_path, &src, line, col);
    let word = word_at_one_based(&src, line, col);
    let symbols = symbols_in_source(&abs_path, &src);
    let sym_decl = symbol_at(&symbols, line as u32, col as u32);
    let uri = path_to_uri(&abs_path.to_string_lossy());
    let ch_u16 = utf8_col_to_utf16(line_at_one_based(&src, line).unwrap_or(""), col.saturating_sub(1));
    let hover_params = json!({ "textDocument": { "uri": uri }, "position": { "line": line - 1, "character": ch_u16 } });
    let hover_val = lsp_features::hover(&mut ws, &registry, &uri, &src, &hover_params, Some(&unit.reflection));
    let hover_md = hover_val.get("contents").and_then(|c| c.get("value")).and_then(Value::as_str).map(str::to_string);

    let sym_name = word.or_else(|| sym_decl.map(|s| s.name.clone())).or_else(|| enclosing.as_ref().map(|e| e.name.clone()));
    let symbol_json = sym_name.as_ref().map(|name| json!({
        "name": name, "kind": sym_decl.map(|s| s.keyword.as_str()).unwrap_or("identifier"), "hover": hover_md,
    }));
    let u_effects = unit_effects(&unit.reflection);
    let entry_val = matching_reflection_entry(&unit.reflection, enclosing.as_ref(), sym_name.as_deref());
    let pack = infer_pack_from_path(file);
    let enclosing_json = enclosing.as_ref().map(|e| json!({
        "kind": e.kind, "keyword": e.keyword, "name": e.name, "start_line": e.start_line, "end_line": e.end_line,
    }));

    if format == "json" {
        let payload = json!({
            "file": file, "position": { "line": line, "col": col },
            "compiler": unit.reflection.compiler, "domain": unit.reflection.domain, "unit_name": unit.reflection.unit_name,
            "pack": pack, "enclosing": enclosing_json, "symbol": symbol_json,
            "effects": { "unit": u_effects, "entry": entry_val },
        });
        return serde_json::to_string_pretty(&payload).map_err(|e| format!("failed to serialize inspect --at JSON: {e}"));
    }

    let mut out = format!("inspect {file}:{line}:{col} ({} / {})", unit.reflection.domain, unit.reflection.unit_name);
    if let Some(p) = &pack { out.push_str(&format!("\npack: {p}")); }
    if let Some(e) = &enclosing { out.push_str(&format!("\nenclosing: {} {} {} (L{}..L{})", e.kind, e.keyword, e.name, e.start_line, e.end_line)); }
    if let Some(name) = &sym_name { out.push_str(&format!("\nsymbol: {name}")); }
    out.push_str(&format!("\neffects: {}", u_effects.join(", ")));
    if let Some(sig) = entry_val.as_ref().and_then(|v| v.get("signature")).and_then(Value::as_str) { out.push_str(&format!("\nentry: {sig}")); }
    if let Some(first) = hover_md.as_deref().and_then(|m| m.lines().next()).filter(|l| !l.is_empty()) { out.push_str(&format!("\nhover: {first}")); }
    Ok(out)
}

fn static_root_keyword(kw: &str) -> Option<&'static str> {
    Some(match kw {
        "application" => "application", "server" => "server", "ui" => "ui", "tui" => "tui",
        "cli" => "cli", "mcp" => "mcp", "core" => "core", "laws" => "laws", "sql" => "sql",
        "views" => "views", "http" => "http", "middleware" => "middleware", "jobs" => "jobs",
        "compose" => "compose", "temporal" => "temporal", "shader" => "shader", "video" => "video",
        "audio" => "audio", "midi" => "midi", "dsp" => "dsp", "nsh" => "nsh", "slm" => "slm",
        _ => return None,
    })
}

fn load_fragments(file: &str, src: &str) -> Vec<(String, String)> {
    let mut frags: Vec<(String, String)> = Vec::new();
    let mut seen: BTreeSet<String> = BTreeSet::new();
    if let Some(root_kw) = DomainRegistry::detect_root(src).ok().flatten().as_deref().and_then(static_root_keyword) {
        let cfg = FragmentConfig {
            root_keyword: root_kw, label: root_kw, err_code: "E-FRAG", cycle_code: "E-FRAG-CYCLE",
            path_code: "E-FRAG-PATH", allow_contained_parent_dir: true, distinguish_cycle: true,
            non_string_msg: "require_relative requires a string literal path",
        };
        if let Ok(loaded) = LoadedSources::load_with_config(file, src, &cfg) {
            for f in loaded.files.into_iter().skip(1) {
                if seen.insert(f.path.clone()) { frags.push((f.path, f.source)); }
            }
        }
    }
    let ws = Workspace::default();
    for link in links_in_source(src) {
        for resolved in ws.resolve_links(Path::new(file), &link) {
            let key = resolved.to_string_lossy().into_owned();
            if seen.insert(key.clone()) {
                if let Ok(body) = fs::read_to_string(&resolved) { frags.push((key, body)); }
            }
        }
    }
    frags
}

fn to_pascal(s: &str) -> String {
    s.split('_').filter(|p| !p.is_empty()).map(|p| {
        let mut chars = p.chars();
        chars.next().map(|c| format!("{}{}", c.to_ascii_uppercase(), chars.as_str())).unwrap_or_default()
    }).collect()
}

fn extract_block_lines(lines: &[&str], start_idx: usize) -> (usize, String) {
    let (mut depth, mut saw_open, mut end_idx) = (0i32, false, start_idx);
    let max_idx = (start_idx + MAX_SNIPPET_LINES).min(lines.len());
    for (idx, line) in lines.iter().enumerate().take(max_idx).skip(start_idx) {
        end_idx = idx;
        for ch in line.chars() {
            if ch == '{' { depth += 1; saw_open = true; } else if ch == '}' { depth -= 1; }
        }
        if (saw_open && depth <= 0) || (!saw_open && line.trim_end().ends_with(';') && idx > start_idx) { break; }
    }
    (end_idx + 1, lines[start_idx..=end_idx].join("\n"))
}

fn find_rust_snippets(emitted: &BTreeMap<String, String>, enc: &EnclosingConstruct) -> Vec<RustSnippet> {
    let raw_name = enc.name.trim_matches(|c| matches!(c, ':' | '"' | '\'' | '/'));
    let snake = raw_name.replace(['/', '-', ' '], "_");
    let pascal = to_pascal(&snake);
    let mut needles: Vec<String> = Vec::new();
    if !snake.is_empty() && snake != enc.keyword {
        needles.extend([
            format!("fn helper_{snake}("), format!("fn cmd_{snake}("), format!("fn law_{snake}("),
            format!("fn {snake}("), format!("fn {snake}<"), format!("struct {pascal}"),
            format!("enum {pascal}"), format!("struct {raw_name}"), format!("`{raw_name}`"),
        ]);
    }
    if raw_name.starts_with('/') { needles.push(format!("\"{raw_name}\"")); }

    let mut rs_files: Vec<(&String, &String)> = emitted.iter().filter(|(k, _)| k.ends_with(".rs")).collect();
    rs_files.sort_by_key(|(k, _)| (if matches!(k.as_str(), "src/main.rs" | "src/lib.rs") { 0 } else { 1 }, k.as_str()));

    let mut snippets = Vec::new();
    for (file, content) in &rs_files {
        let lines: Vec<&str> = content.split('\n').collect();
        let mut idx = 0usize;
        while idx < lines.len() && snippets.len() < MAX_SNIPPETS {
            if !needles.is_empty() && needles.iter().any(|n| lines[idx].contains(n.as_str())) {
                let (end_line, code) = extract_block_lines(&lines, idx);
                snippets.push(RustSnippet { file: (*file).clone(), start_line: idx + 1, end_line, code });
                idx = end_line;
            } else { idx += 1; }
        }
    }
    if snippets.is_empty() {
        if let Some((file, content)) = rs_files.first() {
            let lines: Vec<&str> = content.split('\n').collect();
            let take = lines.len().min(MAX_SNIPPET_LINES);
            snippets.push(RustSnippet { file: (*file).clone(), start_line: 1, end_line: take.max(1), code: lines[..take].join("\n") });
        }
    }
    snippets
}

/// Expand fragments and inspect emitted Rust snippets (`r2r expand <file> [--at line:col]`).
pub fn run_expand(file: &str, at: &str, format: &str) -> Result<String, String> {
    let pos = if at.trim().is_empty() { None } else { Some(parse_at(at)?) };
    let src = read_source(file)?;
    let total_lines = src.split('\n').count().max(1);
    if let Some((line, col)) = pos {
        if line > total_lines {
            return Err(format!("position {line}:{col} is past end of `{file}` ({total_lines} lines)"));
        }
    }
    let fragments = load_fragments(file, &src);
    let unit = default_registry().emit_unit(file, &src, &CompilePolicy::default(), &default_suite()).map_err(|e| e.to_string())?;
    let path = Path::new(file);
    let frag_json: Vec<Value> = fragments.iter().map(|(p, b)| json!({ "path": p, "lines": b.lines().count() })).collect();

    if let Some((line, col)) = pos {
        let enc = find_enclosing_construct(path, &src, line, col).ok_or_else(|| format!("no enclosing construct found at {file}:{line}:{col}"))?;
        let lines: Vec<&str> = src.split('\n').collect();
        let rbst_slice = lines[enc.start_line.saturating_sub(1).min(lines.len())..enc.end_line.min(lines.len())].join("\n");
        let rust_snippets = find_rust_snippets(&unit.files, &enc);
        if format == "json" {
            let payload = json!({
                "file": file, "position": { "line": line, "col": col },
                "enclosing": { "kind": enc.kind, "keyword": enc.keyword, "name": enc.name, "start_line": enc.start_line, "end_line": enc.end_line },
                "rbst_slice": rbst_slice, "fragments": frag_json,
                "rust_snippets": rust_snippets.iter().map(|s| json!({ "file": s.file, "start_line": s.start_line, "end_line": s.end_line, "code": s.code })).collect::<Vec<_>>(),
            });
            return serde_json::to_string_pretty(&payload).map_err(|e| format!("failed to serialize expand JSON: {e}"));
        }
        let mut out = format!("expand {file}:{line}:{col} -> {} {} {} (L{}..L{})\n\n--- .rbst ---\n{rbst_slice}", enc.kind, enc.keyword, enc.name, enc.start_line, enc.end_line);
        for s in &rust_snippets { out.push_str(&format!("\n\n--- {} (L{}..L{}) ---\n{}", s.file, s.start_line, s.end_line, s.code)); }
        return Ok(out);
    }

    let constructs: Vec<Value> = symbols_in_source(path, &src).into_iter().filter(|s| s.depth <= 1)
        .map(|s| json!({ "keyword": s.keyword, "name": s.name, "start_line": s.range.line, "end_line": s.range.end_line })).collect();
    let emitted_files: Vec<Value> = unit.files.iter().map(|(p, b)| json!({ "path": p, "lines": b.lines().count(), "bytes": b.len() })).collect();
    if format == "json" {
        let payload = json!({
            "file": file, "compiler": unit.reflection.compiler, "domain": unit.reflection.domain,
            "fragments": frag_json, "emitted_files": emitted_files, "constructs": constructs,
        });
        return serde_json::to_string_pretty(&payload).map_err(|e| format!("failed to serialize expand JSON: {e}"));
    }
    let mut out = format!("expand {file} ({} / {})\nfragments: {}", unit.reflection.domain, unit.reflection.unit_name, fragments.len());
    for (p, b) in &fragments { out.push_str(&format!("\n  - {p} ({} lines)", b.lines().count())); }
    out.push_str(&format!("\nemitted files: {}", unit.files.len()));
    for (p, b) in &unit.files { out.push_str(&format!("\n  - {p} ({} lines, {} bytes)", b.lines().count(), b.len())); }
    Ok(out)
}

fn collect_rbst_files(dir: &Path, out: &mut Vec<PathBuf>) -> Result<(), String> {
    let mut children: Vec<PathBuf> = fs::read_dir(dir).map_err(|e| format!("failed to read directory `{}`: {e}", dir.display()))?
        .map(|e| e.map(|de| de.path()).map_err(|err| format!("failed to read dir entry: {err}")))
        .collect::<Result<Vec<_>, _>>()?;
    children.sort();
    for path in children {
        if path.is_dir() {
            if !path.file_name().and_then(|n| n.to_str()).is_some_and(|n| FMT_SKIP_DIRS.contains(&n)) {
                collect_rbst_files(&path, out)?;
            }
        } else if is_rbst(&path) { out.push(path); }
    }
    Ok(())
}

fn write_file_atomic(path: &Path, contents: &str) -> Result<(), String> {
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    let file_name = path.file_name().and_then(|n| n.to_str()).unwrap_or("file.rbst");
    let tmp = parent.join(format!(".{file_name}.r2r-fmt-{}.tmp", std::process::id()));
    fs::write(&tmp, contents).map_err(|e| format!("failed to write temp file `{}`: {e}", tmp.display()))?;
    if let Err(err) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        fs::write(path, contents).map_err(|e| format!("failed to write `{}` (rename: {err}): {e}", path.display()))?;
    }
    Ok(())
}

/// Format one `.rbst` file or recursively format a directory (`r2r fmt`).
pub fn run_fmt(target: &str, check: bool, stdout: bool) -> Result<String, String> {
    let path = Path::new(target);
    if !path.exists() { return Err(format!("path not found: `{target}`")); }
    if stdout {
        if path.is_dir() { return Err("r2r fmt --stdout requires a single .rbst file, not a directory".to_string()); }
        let src = read_source(target)?;
        let formatted = r2r_core::format_rbst(target, &src).map_err(|e| e.to_string())?;
        return Ok(formatted.strip_suffix('\n').unwrap_or(&formatted).to_string());
    }
    let mut files = Vec::new();
    if path.is_dir() { collect_rbst_files(path, &mut files)?; } else { files.push(path.to_path_buf()); }
    if check {
        let mut unformatted = Vec::new();
        for f in &files {
            let p_str = f.to_string_lossy().into_owned();
            let src = read_source(&p_str)?;
            if r2r_core::format_rbst(&p_str, &src).map_err(|e| e.to_string())? != src { unformatted.push(p_str); }
        }
        if !unformatted.is_empty() { return Err(format!("needs formatting:\n{}", unformatted.join("\n"))); }
        return Ok(format!("all {} file(s) formatted", files.len()));
    }
    let mut changed = 0usize;
    for f in &files {
        let p_str = f.to_string_lossy().into_owned();
        let src = read_source(&p_str)?;
        let formatted = r2r_core::format_rbst(&p_str, &src).map_err(|e| e.to_string())?;
        if formatted != src { write_file_atomic(f, &formatted)?; changed += 1; }
    }
    Ok(format!("formatted {changed} of {} file(s)", files.len()))
}
