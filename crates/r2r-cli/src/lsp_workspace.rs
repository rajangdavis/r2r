#![forbid(unsafe_code)]

//! Workspace indexing, symbol extraction, and link resolution for the native
//! `r2r lsp` server. Everything here is std-only and JSON-free.

use super::lsp_codec::span_to_lsp_range;
pub use super::lsp_codec::{path_to_uri, uri_to_path};
use r2r_core::fragments::wildcard_match;
use r2r_core::prism_util::{self, DslCall, ParsedFile};
use r2r_core::{DomainRegistry, Span};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Component, Path, PathBuf};

const MAX_FILES: usize = 3_000;
const MAX_DEPTH: usize = 12;
const SKIP_DIRS: &[&str] = &[".git", ".hg", "target", "build", "node_modules", "vendor", "tmp"];

pub fn is_rbst(path: &Path) -> bool {
    path.extension().and_then(|e| e.to_str()) == Some("rbst")
}

fn norm(path: &Path) -> PathBuf {
    if let Ok(c) = fs::canonicalize(path) { return c; }
    let mut cur = path.parent();
    while let Some(anc) = cur {
        if let Ok(ca) = fs::canonicalize(anc) {
            return path.strip_prefix(anc).map(|tail| ca.join(tail)).unwrap_or(ca);
        }
        cur = anc.parent();
    }
    path.to_path_buf()
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Symbol {
    pub name: String, pub detail: String, pub keyword: String,
    pub kind: u32, pub depth: u32, pub path: PathBuf,
    pub range: Span, pub selection: Span,
    pub lsp_range: (u32, u32, u32, u32), pub lsp_selection: (u32, u32, u32, u32),
}

impl Symbol {
    fn new(path: &str, src: &str, kw: &str, name: &str, range: Span, sel: Span, depth: u32) -> Self {
        let detail = if name.is_empty() || name == kw { kw.to_string() } else { format!("{kw} {name}") };
        Self {
            name: name.to_string(), detail, keyword: kw.to_string(), kind: kind_of(kw), depth,
            path: PathBuf::from(path), lsp_range: span_to_lsp_range(src, &range),
            lsp_selection: span_to_lsp_range(src, &sel), range, selection: sel,
        }
    }
    /// True when the 1-based position lies inside this declaration.
    pub fn contains(&self, line: u32, col: u32) -> bool {
        let (line, col) = (line as usize, col as usize);
        let after_start = line > self.range.line || (line == self.range.line && col >= self.range.col);
        let before_end = line < self.range.end_line || (line == self.range.end_line && col <= self.range.end_col);
        after_start && before_end
    }
    fn width(&self) -> u32 {
        ((self.range.end_line - self.range.line) * 10_000 + self.range.end_col.saturating_sub(self.range.col)) as u32
    }
}

pub fn kind_of(keyword: &str) -> u32 {
    match keyword {
        "fragment" | "use_dsl" | "require_relative" | "rust_file" => 1,
        "application" | "server" | "compose" | "ui" | "tui" | "mcp" | "core" | "cli" | "sql"
        | "views" | "http" | "middleware" | "jobs" | "shader" | "video" | "audio" | "midi"
        | "dsp" | "temporal" | "nsh" | "slm" | "laws" => 2,
        "pack" | "controller" | "scope" | "namespace" => 3,
        "model" | "params" | "args" | "schema" | "shapes" => 5,
        "record" | "newtype" | "enum" | "bitflags" | "struct" | "shape" => 23,
        "get" | "post" | "put" | "patch" | "delete" | "head" | "options" | "mount" => 6,
        "field" | "column" | "arg" | "uniform" => 8,
        "def" | "fn" | "query" | "execute" | "service" | "interactor" | "organizer" | "action"
        | "law" | "job" | "cron" | "mailer" | "tool" | "partial" | "layout" | "view" | "state"
        | "body" | "call" | "run" | "resolve" => 12,
        "resources" | "resource" | "part" | "channel" | "web_push" | "webhook" | "telemetry"
        | "auth" | "database" | "table" | "const" | "set" | "transport" | "output" | "entry"
        | "connect" | "serializer" => 14,
        _ => 13,
    }
}

fn indent_of(line: &str) -> usize { line.len() - line.trim_start().len() }

fn call_symbol(parsed: &ParsedFile<'_>, call: &DslCall<'_>, depth: u32) -> Symbol {
    let name = call.pos.iter().find_map(prism_util::as_symbol_or_string).unwrap_or_else(|| call.name.clone());
    Symbol::new(&parsed.path, parsed.source, &call.name, &name, parsed.span(&call.loc), parsed.token_span(&call.loc), depth)
}

fn scan_lines(path: &str, source: &str, start: usize, end: usize, base: u32, out: &mut Vec<Symbol>) {
    let lines: Vec<&str> = source.lines().collect();
    let end = end.min(lines.len());
    let body: Vec<(usize, &str)> = (start.min(end)..end).filter_map(|i| (!lines[i].trim().is_empty()).then(|| (i, lines[i]))).collect();
    let min_indent = body.iter().map(|(_, l)| indent_of(l)).min().unwrap_or(0);
    for (idx, line) in body {
        let trimmed = line.trim_start();
        let kw = trimmed.split_whitespace().next().unwrap_or("").trim_end_matches(':');
        if kind_of(kw) == 13 { continue; }
        let rest = trimmed.get(kw.len()..).unwrap_or("").trim_start();
        let name = rest.split([',', ' ', '(']).next().unwrap_or("").trim_end_matches(',').trim_matches(|c| c == '"' || c == '\'' || c == ':');
        let indent = indent_of(line);
        let range = Span { line: idx + 1, col: indent + 1, end_line: idx + 1, end_col: line.chars().count() + 1 };
        let depth = base + ((indent.saturating_sub(min_indent) / 2) as u32);
        out.push(Symbol::new(path, source, kw, name, range, range, depth));
    }
}

/// Extract every declaration in source by walking the Prism AST.
pub fn symbols_in_source(path: &Path, source: &str) -> Vec<Symbol> {
    let text = path.to_string_lossy();
    let Ok(parsed) = ParsedFile::parse(text.as_ref(), source) else { return Vec::new(); };
    let Ok(top) = parsed.top_level_calls() else {
        let mut out = Vec::new();
        scan_lines(&parsed.path, source, 0, source.lines().count(), 0, &mut out);
        return out;
    };
    let mut out = Vec::new();
    let mut stack: Vec<(DslCall<'_>, u32)> = top.into_iter().map(|c| (c, 0)).collect();
    while let Some((call, depth)) = stack.pop() {
        out.push(call_symbol(&parsed, &call, depth));
        let Some(block) = call.block.as_ref() else { continue };
        match prism_util::block_children(block, &parsed.index, &parsed.path, parsed.source) {
            Ok(children) => stack.extend(children.into_iter().map(|c| (c, depth + 1))),
            Err(_) => {
                let span = parsed.span(&block.location());
                scan_lines(&parsed.path, parsed.source, span.line, span.end_line.saturating_sub(1), depth + 1, &mut out);
            }
        }
    }
    out.sort_by_key(|s| (s.range.line, s.range.col));
    out
}

fn quoted(line: &str, want: usize) -> Option<String> {
    let (mut found, mut quote_char, mut i) = (0usize, None, 0usize);
    let chars: Vec<char> = line.chars().collect();
    while i < chars.len() {
        let c = chars[i];
        if c == '\\' && quote_char.is_some() { i += 2; continue; }
        if c == '"' || c == '\'' {
            match quote_char {
                Some((q, s)) if q == c => {
                    if found == want { return Some(chars[s + 1..i].iter().collect()); }
                    found += 1; quote_char = None;
                }
                None => quote_char = Some((c, i)),
                Some(_) => {}
            }
        }
        i += 1;
    }
    None
}

fn extract_call_link(call: &DslCall<'_>, out: &mut Vec<String>) {
    match call.name.as_str() {
        "use_dsl" | "require_relative" | "schema" | "shapes" | "rust_file" => {
            let link = call.pos.first().and_then(prism_util::as_string)
                .or_else(|| call.kw.iter().find(|(k, _, _)| k == "file").and_then(|(_, _, v)| prism_util::as_string(v)));
            if let Some(p) = link.filter(|s| !s.is_empty()) { out.push(p); }
        }
        "part" => {
            let external = call.block.is_some() || call.kw.iter().any(|(k, _, v)| k == "command" || (k == "external" && prism_util::as_bool(v) == Some(true)));
            if external { return; }
            let explicit = call.kw.iter().find(|(k, _, _)| k == "file").and_then(|(_, _, v)| prism_util::as_string(v))
                .or_else(|| call.pos.get(1).and_then(prism_util::as_string));
            if let Some(p) = explicit.filter(|s| !s.is_empty()) { out.push(p); }
            else if let Some(name) = call.pos.first().and_then(prism_util::as_symbol_or_string).filter(|s| !s.is_empty()) {
                out.push(format!("{name}.rbst"));
            }
        }
        _ => {}
    }
}

/// Fragment / pack / schema / compose part paths referenced by a DSL source file.
pub fn links_in_source(source: &str) -> Vec<String> {
    if let Ok(parsed) = ParsedFile::parse("<links>", source) {
        if let Ok(mut stack) = parsed.top_level_calls() {
            let mut out = Vec::new();
            while let Some(call) = stack.pop() {
                extract_call_link(&call, &mut out);
                if let Some(block) = call.block.as_ref() {
                    if let Ok(children) = prism_util::block_children(block, &parsed.index, &parsed.path, parsed.source) {
                        stack.extend(children);
                    }
                }
            }
            return out;
        }
    }
    let mut out = Vec::new();
    for line in source.lines() {
        let trimmed = line.trim_start();
        let kw = trimmed.split_whitespace().next().unwrap_or("");
        match kw {
            "use_dsl" | "require_relative" | "schema" | "shapes" | "rust_file" => {
                if let Some(v) = quoted(trimmed, 0) { out.push(v); }
            }
            "part" if trimmed.starts_with("part ") => {
                if trimmed.contains("external: true") || trimmed.contains("command:") || trimmed.ends_with(" do") { continue; }
                if let Some(v) = quoted(trimmed, 1).or_else(|| quoted(trimmed, 0).filter(|_| trimmed.contains("file:"))) {
                    out.push(v);
                } else if let Some(rest) = trimmed.strip_prefix("part ") {
                    let name = rest.split([',', ' ']).next().unwrap_or("").trim_matches(|c| c == ':' || c == '"' || c == '\'');
                    if !name.is_empty() { out.push(format!("{name}.rbst")); }
                }
            }
            _ => {}
        }
    }
    out
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FileKind { Root(String), Fragment(String), Pack, Other }

pub fn domain_for_root<'a>(root: &str, registry: &'a DomainRegistry) -> &'a str {
    registry.get_by_root(root).map(|d| d.domain()).unwrap_or("generic")
}

fn fragment_dsl_name(source: &str) -> String {
    if let Ok(parsed) = ParsedFile::parse("<classify>", source) {
        if let Ok(top) = parsed.top_level_calls() {
            if let Some(call) = top.iter().find(|c| c.name == "fragment") {
                if let Some(dsl) = call.kw.iter().find(|(k, _, _)| k == "dsl").and_then(|(_, _, v)| prism_util::as_symbol_or_string(v)) {
                    return dsl;
                }
                if let Some(dsl) = call.pos.first().and_then(prism_util::as_symbol_or_string) { return dsl; }
            }
        }
    }
    if let Some(line) = source.lines().find(|l| l.trim_start().starts_with("fragment")) {
        if let Some(q) = quoted(line, 0) { return q; }
        if let Some(sym) = line.split_whitespace().find(|t| t.starts_with(':') && t.len() > 1) {
            return sym.trim_start_matches(':').trim_end_matches(',').to_string();
        }
    }
    "web".to_string()
}

pub fn classify_source(source: &str, registry: &DomainRegistry) -> FileKind {
    match DomainRegistry::detect_root(source) {
        Ok(Some(root)) if root == "fragment" => FileKind::Fragment(fragment_dsl_name(source)),
        Ok(Some(root)) if root == "pack" => FileKind::Pack,
        Ok(Some(root)) if registry.get_by_root(&root).is_some() => FileKind::Root(root),
        _ => FileKind::Other,
    }
}

#[derive(Debug, Clone)]
struct FileEntry { kind: FileKind, symbols: Vec<Symbol>, links: Vec<String> }

#[derive(Debug, Default)]
pub struct Workspace {
    root: Option<PathBuf>, files: BTreeMap<PathBuf, FileEntry>,
    edges: BTreeMap<PathBuf, Vec<PathBuf>>, scanned: bool, dirty: bool,
}

fn dir_has_root_rbst(dir: &Path, registry: &DomainRegistry) -> bool {
    let Ok(entries) = fs::read_dir(dir) else { return false };
    entries.flatten().any(|e| {
        let p = e.path();
        is_rbst(&p) && fs::read_to_string(&p).is_ok_and(|s| matches!(classify_source(&s, registry), FileKind::Root(_)))
    })
}

fn glob_segments_match(pat: &[&str], path: &[&str]) -> bool {
    match (pat.first(), path.first()) {
        (None, None) => true,
        (Some(&"**"), _) => glob_segments_match(&pat[1..], path) || (!path.is_empty() && glob_segments_match(pat, &path[1..])),
        (Some(p), Some(s)) => wildcard_match(p, s) && glob_segments_match(&pat[1..], &path[1..]),
        _ => false,
    }
}

fn segs_of(p: &Path) -> Vec<&str> {
    p.components().filter_map(|c| match c { Component::Normal(s) => s.to_str(), _ => None }).collect()
}

fn collect_files_under(dir: &Path, depth: usize, out: &mut Vec<PathBuf>) {
    if depth > MAX_DEPTH || out.len() >= MAX_FILES { return; }
    let Ok(entries) = fs::read_dir(dir) else { return };
    let mut children: Vec<PathBuf> = entries.flatten().map(|e| e.path()).collect();
    children.sort();
    for p in children {
        if p.is_dir() && !p.is_symlink() {
            if !p.file_name().and_then(|n| n.to_str()).is_some_and(|n| SKIP_DIRS.contains(&n)) {
                collect_files_under(&p, depth + 1, out);
            }
        } else if p.is_file() { out.push(p); }
    }
}

impl Workspace {
    pub fn set_root(&mut self, root: Option<PathBuf>) {
        self.root = root.map(|p| norm(&p));
        self.files.clear(); self.edges.clear(); self.scanned = false; self.dirty = false;
    }

    pub fn adopt_root(&mut self, path: &Path, registry: &DomainRegistry) {
        if self.root.is_some() { return; }
        let mut cur = path.parent();
        for _ in 0..6 {
            let Some(dir) = cur else { break };
            if dir.join(".git").exists() || dir.join("Cargo.toml").is_file()
                || dir_has_root_rbst(dir, registry) || dir_has_root_rbst(&dir.join("config"), registry)
            {
                self.root = Some(norm(dir));
                return;
            }
            cur = dir.parent();
        }
        if let Some(parent) = path.parent() { self.root = Some(norm(parent)); }
    }

    pub fn ensure_scanned(&mut self, registry: &DomainRegistry) {
        if self.scanned { return; }
        self.scanned = true;
        if let Some(root) = self.root.clone() { self.scan_dir(&root, 0, registry); }
        self.dirty = true;
    }

    fn scan_dir(&mut self, dir: &Path, depth: usize, registry: &DomainRegistry) {
        if depth > MAX_DEPTH || self.files.len() >= MAX_FILES { return; }
        let Ok(entries) = fs::read_dir(dir) else { return };
        let mut children: Vec<PathBuf> = entries.flatten().map(|e| e.path()).collect();
        children.sort();
        for path in children {
            if self.files.len() >= MAX_FILES { return; }
            if !path.is_symlink() && path.is_dir() {
                if !path.file_name().and_then(|n| n.to_str()).is_some_and(|n| SKIP_DIRS.contains(&n)) {
                    self.scan_dir(&path, depth + 1, registry);
                }
            } else if is_rbst(&path) { self.index_disk(&path, registry); }
        }
    }

    fn index_disk(&mut self, path: &Path, registry: &DomainRegistry) {
        let key = norm(path);
        if self.files.contains_key(&key) { return; }
        if let Ok(source) = fs::read_to_string(path) { self.insert(key, &source, registry); }
    }

    fn insert(&mut self, path: PathBuf, source: &str, registry: &DomainRegistry) {
        self.files.insert(path.clone(), FileEntry {
            kind: classify_source(source, registry), symbols: symbols_in_source(&path, source), links: links_in_source(source),
        });
        self.dirty = true;
    }

    /// Replace (or add) one file's index from an open editor buffer.
    pub fn index_text(&mut self, path: &Path, source: &str, registry: &DomainRegistry) {
        self.ensure_scanned(registry);
        self.insert(norm(path), source, registry);
    }

    /// Re-index from disk (when present) or drop from the workspace index (when deleted).
    pub fn reindex_or_remove(&mut self, path: &Path, registry: &DomainRegistry) {
        let key = norm(path);
        if path.is_file() {
            if let Ok(source) = fs::read_to_string(path) { self.insert(key, &source, registry); return; }
        }
        if self.files.remove(&key).is_some() { self.dirty = true; }
    }

    /// Look up path, indexing it from disk when it was never seen.
    pub fn ensure_file(&mut self, path: &Path, registry: &DomainRegistry) {
        self.ensure_scanned(registry);
        let key = norm(path);
        if !self.files.contains_key(&key) && key.is_file() { self.index_disk(&key, registry); }
    }

    fn ensure_edges(&mut self, registry: &DomainRegistry) {
        if !self.dirty { return; }
        for _ in 0..8 {
            let keys: Vec<PathBuf> = self.files.keys().cloned().collect();
            let mut edges: BTreeMap<PathBuf, Vec<PathBuf>> = BTreeMap::new();
            let mut added = false;
            for key in keys {
                let links = self.files.get(&key).map(|e| e.links.clone()).unwrap_or_default();
                for rel in links {
                    for target in self.resolve_links(&key, &rel) {
                        if !self.files.contains_key(&target) { self.index_disk(&target, registry); added = true; }
                        if self.files.contains_key(&target) { edges.entry(key.clone()).or_default().push(target); }
                    }
                }
            }
            self.edges = edges;
            if !added { break; }
        }
        self.dirty = false;
    }

    fn search_bases(&self, from: &Path) -> Vec<PathBuf> {
        let mut bases = Vec::new();
        if let Some(dir) = from.parent() {
            bases.push(norm(dir));
            if dir.file_name().and_then(|n| n.to_str()) == Some("config") {
                if let Some(parent) = dir.parent() { bases.push(norm(parent)); }
            }
        }
        if let Some(root) = &self.root {
            let r = norm(root);
            if !bases.contains(&r) { bases.push(r); }
        }
        bases
    }

    fn resolve_exact_or_ext(&self, cand: &Path) -> Option<PathBuf> {
        let s = cand.to_string_lossy();
        let tries = if s.ends_with(".rbst") || s.ends_with(".rb") { vec![cand.to_path_buf()] } else {
            vec![PathBuf::from(format!("{s}.rbst")), PathBuf::from(format!("{s}.rb")), cand.to_path_buf()]
        };
        tries.into_iter().find_map(|t| {
            let n = norm(&t);
            (self.files.contains_key(&n) || t.is_file()).then_some(n)
        })
    }

    pub fn resolve_links(&self, from: &Path, rel: &str) -> Vec<PathBuf> {
        if rel.is_empty() { return Vec::new(); }
        let rel_path = Path::new(rel);
        if rel_path.is_absolute() { return self.resolve_exact_or_ext(rel_path).into_iter().collect(); }
        let bases = self.search_bases(from);
        if rel.contains('*') {
            let pat = if rel.ends_with(".rbst") || rel.ends_with(".rb") || rel.ends_with('*') { rel.to_string() } else { format!("{rel}.rbst") };
            let pat_segs = segs_of(Path::new(&pat));
            let mut found = BTreeSet::new();
            for base in bases {
                let mut cands = Vec::new();
                collect_files_under(&base, 0, &mut cands);
                cands.extend(self.files.keys().filter(|f| f.starts_with(&base)).cloned());
                for cand in cands {
                    let cn = norm(&cand);
                    if let Ok(tail) = cn.strip_prefix(&base) {
                        if glob_segments_match(&pat_segs, &segs_of(tail)) { found.insert(cn); }
                    }
                }
                if !found.is_empty() { break; }
            }
            return found.into_iter().collect();
        }
        bases.into_iter().find_map(|b| self.resolve_exact_or_ext(&b.join(rel_path))).into_iter().collect()
    }

    pub fn resolve_link(&self, from: &Path, rel: &str) -> Option<PathBuf> {
        self.resolve_links(from, rel).into_iter().next()
    }

    /// Root files that transitively include path through use_dsl / require_relative / part edges.
    pub fn parents_of(&mut self, path: &Path, registry: &DomainRegistry) -> Vec<PathBuf> {
        self.ensure_scanned(registry);
        self.ensure_edges(registry);
        let target = norm(path);
        let roots: Vec<PathBuf> = self.files.iter().filter(|(_, e)| matches!(e.kind, FileKind::Root(_))).map(|(p, _)| p.clone()).collect();
        let mut out = Vec::new();
        for root in roots {
            if root == target { out.push(root); continue; }
            let (mut stack, mut seen) = (vec![root.clone()], BTreeSet::new());
            while let Some(current) = stack.pop() {
                if !seen.insert(current.clone()) { continue; }
                if current == target { out.push(root.clone()); break; }
                if let Some(children) = self.edges.get(&current) { stack.extend(children.iter().cloned()); }
            }
        }
        out
    }

    /// All indexed symbols filtered by a case-insensitive substring.
    pub fn symbols_matching(&mut self, query: &str, registry: &DomainRegistry) -> Vec<Symbol> {
        self.ensure_scanned(registry);
        let needle = query.to_lowercase();
        let mut out: Vec<Symbol> = self.files.values().flat_map(|e| e.symbols.iter())
            .filter(|s| needle.is_empty() || s.name.to_lowercase().contains(&needle)).cloned().collect();
        out.sort_by(|a, b| a.name.cmp(&b.name).then(a.path.cmp(&b.path)));
        out
    }

    /// Find one declaration by name, preferring the file in front.
    pub fn find_symbol(&mut self, name: &str, prefer: &Path, registry: &DomainRegistry) -> Option<Symbol> {
        self.ensure_scanned(registry);
        let prefer = norm(prefer);
        let mut fallback = None;
        for (path, entry) in &self.files {
            for symbol in &entry.symbols {
                if symbol.name == name {
                    if *path == prefer { return Some(symbol.clone()); }
                    fallback.get_or_insert_with(|| symbol.clone());
                }
            }
        }
        fallback
    }

    /// Relative .rbst paths offered while completing a fragment string.
    pub fn relative_rbst_paths(&mut self, from: &Path, registry: &DomainRegistry) -> Vec<String> {
        self.ensure_scanned(registry);
        let mut out = Vec::new();
        let from_dir = norm(from.parent().unwrap_or(Path::new("/")));
        for path in self.files.keys() {
            if let Ok(rel) = path.strip_prefix(&from_dir) { out.push(rel.to_string_lossy().into_owned()); }
            if let Some(root) = &self.root {
                if let Ok(rel) = path.strip_prefix(&norm(root)) { out.push(rel.to_string_lossy().into_owned()); }
            }
        }
        out.sort(); out.dedup();
        out
    }
}

/// Innermost symbol containing the 1-based position.
pub fn symbol_at(symbols: &[Symbol], line: u32, col: u32) -> Option<&Symbol> {
    symbols.iter().filter(|s| s.contains(line, col)).min_by_key(|s| s.width())
}
