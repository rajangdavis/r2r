use crate::diagnostic::{CompileError, Diagnostic, Span};
use crate::prism_util::{as_string, as_symbol, block_children, loc_byte_range, DslCall, ParsedFile};
use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Component, Path, PathBuf};

pub mod unit;
pub use unit::{
    is_shared_stmt_allowed, load_units, parse_unit_embed_file, validate_shared_block_stmts,
    UnitFragmentConfig, UnitFragmentKind, UnitSource, SHARED_FRAGMENT_DECLS,
};

/// Configuration parameterizing multi-file `require_relative` fragment loading across domains.
#[derive(Debug, Clone, Copy)]
pub struct FragmentConfig {
    /// Root block keyword (e.g. `"ui"` or `"tui"`).
    pub root_keyword: &'static str,
    /// Human label used in fragment diagnostics (e.g. `"GPUI"` or `"tui"`).
    pub label: &'static str,
    /// Diagnostic code for general fragment errors.
    pub err_code: &'static str,
    /// Diagnostic code for cycle / duplicate include errors.
    pub cycle_code: &'static str,
    /// Diagnostic code for path containment / traversal errors.
    pub path_code: &'static str,
    /// Allow `..` components inside `require_relative` when the resolved path stays inside `root_dir`.
    pub allow_contained_parent_dir: bool,
    /// Track active recursion stack separately to emit cycle-specific diagnostics.
    pub distinguish_cycle: bool,
    /// Error message when a `require_relative` argument is not a string literal.
    pub non_string_msg: &'static str,
}

/// One loaded source file (root app or `fragment dsl: :<root>` file).
#[derive(Debug, Clone)]
pub struct LoadedFile {
    pub path: String,
    pub source: String,
    pub dir: PathBuf,
}

/// Owned source buffers for a root DSL file and all recursively included fragments.
#[derive(Debug, Clone)]
pub struct LoadedSources {
    pub files: Vec<LoadedFile>,
    /// Maps `(caller_file_idx, require_relative_start_byte)` to loaded fragment indices.
    pub frag_map: BTreeMap<(usize, usize), Vec<usize>>,
}

/// Parsed Prism trees borrowing from `LoadedSources`.
pub struct ParsedSources<'a> {
    pub files: Vec<ParsedFile<'a>>,
    pub frag_map: BTreeMap<(usize, usize), Vec<usize>>,
}

impl<'a> ParsedSources<'a> {
    pub fn parse(loaded: &'a LoadedSources) -> Result<Self, CompileError> {
        let mut files = Vec::with_capacity(loaded.files.len());
        for f in &loaded.files {
            files.push(ParsedFile::parse(&f.path, &f.source)?);
        }
        Ok(Self { files, frag_map: loaded.frag_map.clone() })
    }

    pub fn file(&self, idx: usize) -> &ParsedFile<'a> {
        self.files.get(idx).unwrap_or(&self.files[0])
    }
}

fn frag_err(path: &str, src: &str, start: usize, end: usize, code: &str, msg: impl Into<String>) -> CompileError {
    Diagnostic::bad(path, src, start, end, code, msg, None, std::iter::empty::<&str>())
}

fn diag_at_start(path: &str, code: &str, msg: impl Into<String>) -> Diagnostic {
    Diagnostic::at(path, Span { line: 1, col: 1, end_line: 1, end_col: 1 }, code, msg)
}

impl LoadedSources {
    /// Load a root `.rbst` source string and recursively read any `require_relative` fragments.
    pub fn load_with_config(root_path: &str, root_source: &str, cfg: &FragmentConfig) -> Result<Self, CompileError> {
        let root_dir = parent_dir(root_path);
        let mut loaded = Self {
            files: vec![LoadedFile {
                path: root_path.to_string(),
                source: root_source.to_string(),
                dir: root_dir,
            }],
            frag_map: BTreeMap::new(),
        };
        let root_canon = canonical_or_abs(Path::new(root_path));
        let mut included: BTreeSet<PathBuf> = BTreeSet::new();
        let mut active: BTreeSet<PathBuf> = BTreeSet::new();
        included.insert(root_canon.clone());
        active.insert(root_canon);

        let parsed = ParsedFile::parse(root_path, root_source)?;
        let Some(program) = parsed.result().node().as_program_node() else { return Ok(loaded); };
        let stmts: Vec<ruby_prism::Node<'_>> = program.statements().body().iter().collect();
        if stmts.len() != 1 { return Ok(loaded); }
        let Some(call_node) = stmts[0].as_call_node() else { return Ok(loaded); };
        if call_node.receiver().is_some() || call_node.name().as_slice() != cfg.root_keyword.as_bytes() {
            return Ok(loaded);
        }
        let Some(block) = call_node.block().and_then(|b| b.as_block_node()) else { return Ok(loaded); };

        let calls = block_children(&block, &parsed.index, &parsed.path, parsed.source)?;
        let reqs = extract_requires(&parsed, &calls, cfg)?;
        drop(calls);
        drop(parsed);

        for req in reqs {
            loaded.load_require(0, req, cfg, &mut included, &mut active)?;
        }
        Ok(loaded)
    }

    fn load_require(
        &mut self,
        caller_idx: usize,
        req: RequireCall,
        cfg: &FragmentConfig,
        included: &mut BTreeSet<PathBuf>,
        active: &mut BTreeSet<PathBuf>,
    ) -> Result<(), CompileError> {
        let root_dir = self.files[0].dir.clone();
        let caller_dir = self.files[caller_idx].dir.clone();
        let cpath = self.files[caller_idx].path.clone();
        let csrc = self.files[caller_idx].source.clone();
        let resolved = resolve_part_files(&req.rel, &caller_dir, &root_dir, &cpath, &csrc, req.start, req.end, cfg)?;
        let mut child_indices = Vec::with_capacity(resolved.len());

        for file_path in resolved {
            let canon = canonical_or_abs(&file_path);
            let display = file_path.to_string_lossy().into_owned();
            if cfg.distinguish_cycle && active.contains(&canon) {
                return Err(frag_err(
                    &cpath, &csrc, req.start, req.end, cfg.cycle_code,
                    format!("fragment cycle detected including `{}` ({display})", req.rel),
                ));
            }
            if !included.insert(canon.clone()) {
                let msg = if cfg.distinguish_cycle {
                    format!("fragment `{}` ({display}) is already included in the app", req.rel)
                } else {
                    format!("{} ({display}) is already included in the app", req.rel)
                };
                return Err(frag_err(&cpath, &csrc, req.start, req.end, cfg.cycle_code, msg));
            }
            let src = read_source_file(&file_path).map_err(|e| {
                frag_err(&cpath, &csrc, req.start, req.end, cfg.err_code, format!("cannot read fragment `{display}`: {e}"))
            })?;
            let dir = parent_dir(&display);
            let child_idx = self.files.len();
            self.files.push(LoadedFile { path: display, source: src, dir });
            child_indices.push(child_idx);

            let nested_reqs = {
                let pf = ParsedFile::parse(&self.files[child_idx].path, &self.files[child_idx].source)?;
                let calls = fragment_block_calls(&pf, cfg)?;
                extract_requires(&pf, &calls, cfg)?
            };
            active.insert(canon.clone());
            for nested in nested_reqs {
                self.load_require(child_idx, nested, cfg, included, active)?;
            }
            active.remove(&canon);
        }

        self.frag_map.insert((caller_idx, req.start), child_indices);
        Ok(())
    }
}

/// Convenience wrapper for `LoadedSources::load_with_config`.
pub fn load(root_path: &str, root_source: &str, cfg: &FragmentConfig) -> Result<LoadedSources, CompileError> {
    LoadedSources::load_with_config(root_path, root_source, cfg)
}

struct RequireCall {
    rel: String,
    start: usize,
    end: usize,
}

fn extract_requires(parsed: &ParsedFile<'_>, calls: &[DslCall<'_>], cfg: &FragmentConfig) -> Result<Vec<RequireCall>, CompileError> {
    let mut out = Vec::new();
    for c in calls {
        if c.name != "require_relative" { continue; }
        let (start, end) = loc_byte_range(parsed.source, &c.loc);
        if c.pos.len() != 1 || !c.kw.is_empty() || c.block.is_some() {
            return Err(frag_err(&parsed.path, parsed.source, start, end, cfg.err_code, "`require_relative \"part\"` takes one string path"));
        }
        let Some(rel) = as_string(&c.pos[0]) else {
            let (s, e) = loc_byte_range(parsed.source, &c.pos[0].location());
            return Err(frag_err(&parsed.path, parsed.source, s, e, cfg.err_code, cfg.non_string_msg));
        };
        out.push(RequireCall { rel, start, end });
    }
    Ok(out)
}

/// Validate that a parsed fragment file is `fragment dsl: :<root> do ... end` and return its DSL calls.
pub fn fragment_block_calls<'a>(parsed: &'a ParsedFile<'a>, cfg: &FragmentConfig) -> Result<Vec<DslCall<'a>>, CompileError> {
    let Some(program) = parsed.result().node().as_program_node() else {
        return Err(bad_fragment_root(parsed, 0, 0, cfg));
    };
    let stmts: Vec<ruby_prism::Node<'a>> = program.statements().body().iter().collect();
    if stmts.len() != 1 {
        let (s, e) = stmts.first().map(|n| loc_byte_range(parsed.source, &n.location())).unwrap_or((0, 0));
        return Err(bad_fragment_root(parsed, s, e, cfg));
    }
    let Some(call_node) = stmts[0].as_call_node() else {
        let (s, e) = loc_byte_range(parsed.source, &stmts[0].location());
        return Err(bad_fragment_root(parsed, s, e, cfg));
    };
    let (s, e) = loc_byte_range(parsed.source, &call_node.location());
    if call_node.receiver().is_some()
        || call_node.name().as_slice() != b"fragment"
        || call_node.block().and_then(|b| b.as_block_node()).is_none()
    {
        return Err(bad_fragment_root(parsed, s, e, cfg));
    }
    let dsl_call = DslCall::from_call(&call_node, &parsed.index, &parsed.path, parsed.source)?;
    let dsl_ok = dsl_call.pos.is_empty()
        && dsl_call.kw.len() == 1
        && dsl_call.kw[0].0 == "dsl"
        && as_symbol(&dsl_call.kw[0].2).as_deref() == Some(cfg.root_keyword);
    if !dsl_ok {
        return Err(frag_err(
            &parsed.path, parsed.source, s, e, cfg.err_code,
            format!("a {} fragment must say `fragment dsl: :{} do`", cfg.label, cfg.root_keyword),
        ));
    }
    let block = dsl_call.block.as_ref().expect("checked");
    let children = block_children(block, &parsed.index, &parsed.path, parsed.source)?;
    for ch in &children {
        if ch.name == cfg.root_keyword {
            let (cs, ce) = loc_byte_range(parsed.source, &ch.loc);
            return Err(frag_err(
                &parsed.path, parsed.source, cs, ce, cfg.err_code,
                format!("a fragment holds what a `{}` body holds, without `{}`", cfg.root_keyword, cfg.root_keyword),
            ));
        }
    }
    Ok(children)
}

/// Return raw Prism call statements inside a validated `fragment dsl: :<root> do ... end` file.
pub fn fragment_stmt_calls<'a>(parsed: &'a ParsedFile<'a>, cfg: &FragmentConfig) -> Result<Vec<ruby_prism::CallNode<'a>>, CompileError> {
    let _ = fragment_block_calls(parsed, cfg)?;
    let program = parsed.result().node().as_program_node().expect("validated");
    let root = program.statements().body().iter().next().and_then(|n| n.as_call_node()).expect("validated");
    let block = root.block().and_then(|b| b.as_block_node()).expect("validated");
    let mut out = Vec::new();
    if let Some(body) = block.body().and_then(|b| b.as_statements_node()) {
        for s in body.body().iter() {
            if let Some(c) = s.as_call_node() { out.push(c); }
        }
    }
    Ok(out)
}

fn bad_fragment_root(parsed: &ParsedFile<'_>, start: usize, end: usize, cfg: &FragmentConfig) -> CompileError {
    frag_err(
        &parsed.path, parsed.source, start, end, cfg.err_code,
        format!("a {} fragment is one block: `fragment dsl: :{} do ... end`", cfg.label, cfg.root_keyword),
    )
}

/// Return the parent directory of `path`, or `.` if empty or absent.
pub fn parent_dir(path: &str) -> PathBuf {
    match Path::new(path).parent() {
        Some(par) if !par.as_os_str().is_empty() => par.to_path_buf(),
        _ => PathBuf::from("."),
    }
}

/// Canonicalize `path` if it exists, otherwise resolve relative to the current working directory.
pub fn canonical_or_abs(path: &Path) -> PathBuf {
    if let Ok(c) = std::fs::canonicalize(path) { return c; }
    if path.is_absolute() { path.to_path_buf() }
    else if let Ok(cwd) = std::env::current_dir() { cwd.join(path) }
    else { path.to_path_buf() }
}

thread_local! {
    static SOURCE_OVERLAY: RefCell<Option<BTreeMap<PathBuf, String>>> = const { RefCell::new(None) };
}

struct OverlayGuard(Option<BTreeMap<PathBuf, String>>);
impl Drop for OverlayGuard {
    fn drop(&mut self) {
        let prev = self.0.take();
        SOURCE_OVERLAY.with(|cell| *cell.borrow_mut() = prev);
    }
}

/// Execute `f` with a thread-local source overlay shadowing disk files by raw and canonical path.
pub fn with_source_overlay<T>(docs: &BTreeMap<PathBuf, String>, f: impl FnOnce() -> T) -> T {
    let mut map = BTreeMap::new();
    for (p, src) in docs {
        let canon = canonical_or_abs(p);
        map.insert(p.clone(), src.clone());
        if canon != *p { map.insert(canon, src.clone()); }
    }
    let prev = SOURCE_OVERLAY.with(|cell| cell.borrow_mut().replace(map));
    let _guard = OverlayGuard(prev);
    f()
}

/// Read a source file from the active thread-local overlay if present, else from disk.
pub fn read_source_file(path: &Path) -> std::io::Result<String> {
    let hit = SOURCE_OVERLAY.with(|cell| {
        let guard = cell.borrow();
        let map = guard.as_ref()?;
        map.get(path).or_else(|| map.get(&canonical_or_abs(path))).cloned()
    });
    match hit { Some(src) => Ok(src), None => std::fs::read_to_string(path) }
}

/// Return `true` if `path` is present in the active source overlay or exists as a file on disk.
pub fn source_file_exists(path: &Path) -> bool {
    SOURCE_OVERLAY.with(|cell| {
        cell.borrow().as_ref().is_some_and(|m| m.contains_key(path) || m.contains_key(&canonical_or_abs(path)))
    }) || path.is_file()
}

/// Return overlay file paths whose parent matches `dir` (raw or canonical), deduped by canonical path.
pub fn overlay_files_in_dir(dir: &Path) -> Vec<PathBuf> {
    let dir_canon = canonical_or_abs(dir);
    SOURCE_OVERLAY.with(|cell| {
        let guard = cell.borrow();
        let Some(map) = guard.as_ref() else { return Vec::new(); };
        let mut by_canon: BTreeMap<PathBuf, PathBuf> = BTreeMap::new();
        for key in map.keys() {
            let raw_hit = key.parent() == Some(dir);
            if !raw_hit && !key.parent().is_some_and(|p| canonical_or_abs(p) == dir_canon) { continue; }
            by_canon.entry(canonical_or_abs(key))
                .and_modify(|cur| if raw_hit && cur.parent() != Some(dir) { *cur = key.clone(); })
                .or_insert_with(|| key.clone());
        }
        by_canon.into_values().collect()
    })
}

/// Resolve the project root directory from an on-disk or overlay spec path.
pub fn resolve_project_root(path: &str) -> Option<PathBuf> {
    let p = Path::new(path);
    if !source_file_exists(p) { return None; }
    let parent = p.parent()?;
    if parent.as_os_str().is_empty() { Some(PathBuf::from(".")) } else { Some(parent.to_path_buf()) }
}

/// Validate a relative asset/fragment/source path against empty, absolute, or `..` traversal.
pub fn validate_rel_path(diag_path: &str, rel: &str, code: &str, kind: &str) -> Result<PathBuf, CompileError> {
    if rel.is_empty() {
        return Err(CompileError::from_diagnostic(diag_at_start(diag_path, code, format!("{kind} path cannot be empty"))));
    }
    let p = Path::new(rel);
    if p.is_absolute() {
        return Err(CompileError::from_diagnostic(diag_at_start(diag_path, code, format!("{kind} path `{rel}` must be relative"))));
    }
    for comp in p.components() {
        match comp {
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(CompileError::from_diagnostic(diag_at_start(
                    diag_path, code, format!("{kind} path `{rel}` must not escape project root"),
                )));
            }
            Component::CurDir | Component::Normal(_) => {}
        }
    }
    Ok(p.to_path_buf())
}

/// Resolve a relative file under `app_root` (disk or overlay), rejecting missing files and symlink escapes.
pub fn resolve_contained_file(app_root: &Path, diag_path: &str, rel: &str, code: &str, kind: &str) -> Result<(PathBuf, PathBuf), CompileError> {
    let rel_buf = validate_rel_path(diag_path, rel, code, kind)?;
    let full = app_root.join(&rel_buf);
    if !source_file_exists(&full) {
        return Err(CompileError::from_diagnostic(diag_at_start(diag_path, code, format!("missing {kind} file `{rel}`"))));
    }
    let canon_root = std::fs::canonicalize(app_root).unwrap_or_else(|_| canonical_or_abs(app_root));
    let canon = if let Ok(c) = std::fs::canonicalize(&full) { c } else {
        let mut cur = full.parent();
        let mut resolved = None;
        while let Some(anc) = cur {
            if let Ok(ca) = std::fs::canonicalize(anc) {
                resolved = Some(full.strip_prefix(anc).map(|tail| ca.join(tail)).unwrap_or(ca));
                break;
            }
            cur = anc.parent();
        }
        resolved.unwrap_or_else(|| canonical_or_abs(&full))
    };
    if !canon.starts_with(&canon_root) {
        return Err(CompileError::from_diagnostic(diag_at_start(diag_path, code, format!("{kind} path `{rel}` escapes project root via symlink"))));
    }
    Ok((full, canon))
}

#[allow(clippy::too_many_arguments)]
fn resolve_contained_rel(rel: &str, dir: &Path, root_dir: &Path, cpath: &str, csrc: &str, start: usize, end: usize, cfg: &FragmentConfig) -> Result<PathBuf, CompileError> {
    let err = || frag_err(cpath, csrc, start, end, cfg.path_code, format!("fragment path `{rel}` must be relative and stay inside the app directory"));
    let p = Path::new(rel);
    if rel.is_empty() || p.is_absolute() { return Err(err()); }
    if !cfg.allow_contained_parent_dir {
        if p.components().any(|c| matches!(c, Component::ParentDir | Component::RootDir | Component::Prefix(_))) {
            return Err(err());
        }
        return Ok(dir.join(rel));
    }
    if rel.contains("**") { return Err(err()); }
    let rel_dir = dir
        .strip_prefix(root_dir)
        .map(Path::to_path_buf)
        .or_else(|_| canonical_or_abs(dir).strip_prefix(canonical_or_abs(root_dir)).map(Path::to_path_buf))
        .map_err(|_| err())?;
    let mut parts: Vec<std::ffi::OsString> = Vec::new();
    for c in rel_dir.components().chain(p.components()) {
        match c {
            Component::CurDir => {}
            Component::Normal(s) => parts.push(s.to_os_string()),
            Component::ParentDir => if parts.pop().is_none() { return Err(err()); },
            Component::RootDir | Component::Prefix(_) => return Err(err()),
        }
    }
    if parts.is_empty() { return Err(err()); }
    let mut out = root_dir.to_path_buf();
    for seg in parts { out.push(seg); }
    Ok(out)
}

#[allow(clippy::too_many_arguments)]
fn ensure_contained_path(cand: &Path, root_dir: &Path, rel: &str, cpath: &str, csrc: &str, start: usize, end: usize, cfg: &FragmentConfig) -> Result<(), CompileError> {
    if let Ok(cr) = std::fs::canonicalize(root_dir) {
        let target = std::fs::canonicalize(cand).ok().or_else(|| cand.parent().and_then(|p| std::fs::canonicalize(p).ok()));
        if let Some(cc) = target {
            if !cc.starts_with(&cr) {
                return Err(frag_err(cpath, csrc, start, end, cfg.path_code, format!("fragment path `{rel}` escapes the app directory via symlink")));
            }
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn resolve_part_files(rel: &str, dir: &Path, root_dir: &Path, cpath: &str, csrc: &str, start: usize, end: usize, cfg: &FragmentConfig) -> Result<Vec<PathBuf>, CompileError> {
    let base = resolve_contained_rel(rel, dir, root_dir, cpath, csrc, start, end, cfg)?;
    if rel.contains('*') {
        let pat_path = if rel.ends_with(".rbst") || rel.ends_with(".rb") { base } else { PathBuf::from(format!("{}.rbst", base.display())) };
        if pat_path.parent().and_then(|p| p.to_str()).is_some_and(|p| p.contains('*')) {
            return Err(frag_err(cpath, csrc, start, end, cfg.path_code, format!("fragment glob `{rel}` may only use `*` in the filename")));
        }
        let search_dir = pat_path.parent().unwrap_or(dir);
        if search_dir.exists() { ensure_contained_path(search_dir, root_dir, rel, cpath, csrc, start, end, cfg)?; }
        let file_pat = pat_path.file_name().and_then(|s| s.to_str()).unwrap_or("");
        let (mut found, mut seen) = (Vec::new(), BTreeSet::new());
        let disk_paths = std::fs::read_dir(search_dir).ok().into_iter().flatten().flatten().map(|e| e.path()).filter(|p| p.is_file());
        for path in disk_paths.chain(overlay_files_in_dir(search_dir)) {
            if path.file_name().and_then(|s| s.to_str()).is_some_and(|n| wildcard_match(file_pat, n)) {
                ensure_contained_path(&path, root_dir, rel, cpath, csrc, start, end, cfg)?;
                if seen.insert(canonical_or_abs(&path)) { found.push(path); }
            }
        }
        found.sort();
        if found.is_empty() { return Err(frag_err(cpath, csrc, start, end, cfg.err_code, format!("`{rel}` matches no .rbst file in {}", dir.display()))); }
        return Ok(found);
    }
    for cand in [PathBuf::from(format!("{}.rbst", base.display())), PathBuf::from(format!("{}.rb", base.display())), base] {
        if source_file_exists(&cand) {
            ensure_contained_path(&cand, root_dir, rel, cpath, csrc, start, end, cfg)?;
            return Ok(vec![cand]);
        }
    }
    Err(frag_err(cpath, csrc, start, end, cfg.err_code, format!("no fragment `{rel}`: looked for {rel}.rbst and {rel}.rb in {}", dir.display())))
}

/// Match a simple `*` filename wildcard pattern against `text`.
pub fn wildcard_match(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    let (mut pi, mut ti) = (0usize, 0usize);
    let mut star_pi: Option<usize> = None;
    let mut star_ti = 0usize;
    while ti < t.len() {
        if pi < p.len() && p[pi] == t[ti] { pi += 1; ti += 1; }
        else if pi < p.len() && p[pi] == '*' { star_pi = Some(pi); pi += 1; star_ti = ti; }
        else if let Some(sp) = star_pi { pi = sp + 1; star_ti += 1; ti = star_ti; }
        else { return false; }
    }
    while pi < p.len() && p[pi] == '*' { pi += 1; }
    pi == p.len()
}

#[cfg(test)]
mod tests {
    use super::*;
    const CFG: FragmentConfig = FragmentConfig {
        root_keyword: "ui", label: "UI", err_code: "E-UI", cycle_code: "E-CYC", path_code: "E-PATH",
        allow_contained_parent_dir: true, distinguish_cycle: true, non_string_msg: "string",
    };
    #[test]
    fn overlay_shadows_disk_and_resolves_unsaved_direct_and_glob_fragments() {
        let dir = std::env::temp_dir().join(format!("r2r_frag_ov_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir); std::fs::create_dir_all(dir.join("widgets")).unwrap();
        let disk_part = dir.join("widgets/disk.rbst");
        std::fs::write(&disk_part, "fragment dsl: :ui do\n  text \"disk\"\nend\n").unwrap();
        std::fs::write(dir.join("shared.rb"), "fragment dsl: :shared do\n  helper :h do\n    1\n  end\nend\n").unwrap();
        let root_p = dir.join("app.rbst");
        let root_s = "ui do\n  require_relative \"widgets/*\"\n  require_relative \"unsaved\"\nend\n";
        let mut ov = BTreeMap::new();
        ov.insert(root_p.clone(), root_s.into());
        ov.insert(disk_part.clone(), "fragment dsl: :ui do\n  text \"overlay\"\nend\n".into());
        ov.insert(dir.join("widgets/new_w.rbst"), "fragment dsl: :ui do\n  text \"new_glob\"\nend\n".into());
        ov.insert(dir.join("unsaved.rbst"), "fragment dsl: :ui do\n  text \"unsaved_direct\"\nend\n".into());
        ov.insert(dir.join("shared.rb"), "fragment dsl: :shared do\n  helper :h do\n    2\n  end\nend\n".into());
        with_source_overlay(&ov, || {
            let loaded = load(&root_p.to_string_lossy(), root_s, &CFG).unwrap();
            assert_eq!(loaded.files.len(), 4);
            assert!(loaded.files.iter().any(|f| f.source.contains("overlay") && !f.source.contains("disk")));
            assert!(loaded.files.iter().any(|f| f.source.contains("new_glob")));
            assert!(loaded.files.iter().any(|f| f.source.contains("unsaved_direct")));
            let ucfg = UnitFragmentConfig {
                root_keyword: "cli", allowed_fragment_dsls: &["cli", "shared"], top_level_root_wrappers: &["cli"],
                recurse_use_dsl_blocks: &[], err_code: "E-U", cycle_code: "E-UC", path_code: "E-UP", label: "CLI",
                allow_unit_dir_fallback: true, dedup_use_dsls: true, eager_validate_shared: true,
            };
            let units = load_units(&root_p.to_string_lossy(), "cli do\n  use_dsl \"shared.rb\"\nend\n", &ucfg).unwrap();
            assert!(units[1].source.contains("2"));
        });
        assert!(read_source_file(&disk_part).unwrap().contains("disk"));
        let _ = std::fs::remove_dir_all(&dir);
    }
    #[test]
    fn overlay_guard_restores_clean_state_on_panic() {
        let p = PathBuf::from("/tmp/r2r_nonexistent_overlay_panic.rbst");
        let mut ov = BTreeMap::new(); ov.insert(p.clone(), "hello".into());
        let res = std::panic::catch_unwind(|| with_source_overlay(&ov, || { assert!(source_file_exists(&p)); panic!("boom"); }));
        assert!(res.is_err()); assert!(!source_file_exists(&p));
    }
}
