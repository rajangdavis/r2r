use r2r_core::diagnostic::{CompileError, Diagnostic};
use r2r_core::prism_util::{
    as_string, as_symbol, block_children, loc_byte_range, DslCall, ParsedFile,
};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Component, Path, PathBuf};

/// One loaded source file (root `ui` app or `fragment dsl: :ui` file).
#[derive(Debug, Clone)]
pub struct LoadedFile {
    pub path: String,
    pub source: String,
    pub dir: PathBuf,
}

/// Owned source buffers for a root GPUI file and all recursively included fragments.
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

impl LoadedSources {
    /// Load a root `.rbst` source string and recursively read any `require_relative` fragments.
    pub fn load(root_path: &str, root_source: &str) -> Result<Self, CompileError> {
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
        if call_node.receiver().is_some() || call_node.name().as_slice() != b"ui" { return Ok(loaded); }
        let Some(block) = call_node.block().and_then(|b| b.as_block_node()) else { return Ok(loaded); };

        let calls = block_children(&block, &parsed.index, &parsed.path, parsed.source)?;
        let reqs = extract_requires(&parsed, &calls)?;
        drop(calls);
        drop(parsed);

        for req in reqs {
            loaded.load_require(0, req, &mut included, &mut active)?;
        }
        Ok(loaded)
    }

    fn load_require(
        &mut self,
        caller_idx: usize,
        req: RequireCall,
        included: &mut BTreeSet<PathBuf>,
        active: &mut BTreeSet<PathBuf>,
    ) -> Result<(), CompileError> {
        let root_dir = self.files[0].dir.clone();
        let caller_dir = self.files[caller_idx].dir.clone();
        let cpath = self.files[caller_idx].path.clone();
        let csrc = self.files[caller_idx].source.clone();
        let resolved = resolve_part_files(&req.rel, &caller_dir, &root_dir, &cpath, &csrc, req.start, req.end)?;
        let mut child_indices = Vec::with_capacity(resolved.len());

        for file_path in resolved {
            let canon = canonical_or_abs(&file_path);
            let display = file_path.to_string_lossy().into_owned();
            if active.contains(&canon) {
                return Err(frag_err(
                    &cpath, &csrc, req.start, req.end, "E-GPUI-FRAGMENT-CYCLE",
                    format!("fragment cycle detected including `{}` ({display})", req.rel),
                ));
            }
            if !included.insert(canon.clone()) {
                return Err(frag_err(
                    &cpath, &csrc, req.start, req.end, "E-GPUI-FRAGMENT-CYCLE",
                    format!("fragment `{}` ({display}) is already included in the app", req.rel),
                ));
            }
            let src = std::fs::read_to_string(&file_path).map_err(|e| {
                frag_err(&cpath, &csrc, req.start, req.end, "E-GPUI-FRAGMENT", format!("cannot read fragment `{display}`: {e}"))
            })?;
            let dir = parent_dir(&display);
            let child_idx = self.files.len();
            self.files.push(LoadedFile { path: display, source: src, dir });
            child_indices.push(child_idx);

            let nested_reqs = {
                let pf = ParsedFile::parse(&self.files[child_idx].path, &self.files[child_idx].source)?;
                let calls = fragment_block_calls(&pf)?;
                extract_requires(&pf, &calls)?
            };
            active.insert(canon.clone());
            for nested in nested_reqs {
                self.load_require(child_idx, nested, included, active)?;
            }
            active.remove(&canon);
        }

        self.frag_map.insert((caller_idx, req.start), child_indices);
        Ok(())
    }
}

struct RequireCall {
    rel: String,
    start: usize,
    end: usize,
}

fn extract_requires(parsed: &ParsedFile<'_>, calls: &[DslCall<'_>]) -> Result<Vec<RequireCall>, CompileError> {
    let mut out = Vec::new();
    for c in calls {
        if c.name != "require_relative" { continue; }
        let (start, end) = loc_byte_range(parsed.source, &c.loc);
        if c.pos.len() != 1 || !c.kw.is_empty() || c.block.is_some() {
            return Err(frag_err(&parsed.path, parsed.source, start, end, "E-GPUI-FRAGMENT", "`require_relative \"part\"` takes one string path"));
        }
        let Some(rel) = as_string(&c.pos[0]) else {
            let (s, e) = loc_byte_range(parsed.source, &c.pos[0].location());
            return Err(frag_err(&parsed.path, parsed.source, s, e, "E-GPUI-FRAGMENT", "fragment path must be a string literal"));
        };
        out.push(RequireCall { rel, start, end });
    }
    Ok(out)
}

/// Validate that a parsed fragment file is `fragment dsl: :ui do ... end` and return its DSL calls.
pub fn fragment_block_calls<'a>(parsed: &'a ParsedFile<'a>) -> Result<Vec<DslCall<'a>>, CompileError> {
    let Some(program) = parsed.result().node().as_program_node() else {
        return Err(bad_fragment_root(parsed, 0, 0));
    };
    let stmts: Vec<ruby_prism::Node<'a>> = program.statements().body().iter().collect();
    if stmts.len() != 1 {
        let (s, e) = stmts.first().map(|n| loc_byte_range(parsed.source, &n.location())).unwrap_or((0, 0));
        return Err(bad_fragment_root(parsed, s, e));
    }
    let Some(call_node) = stmts[0].as_call_node() else {
        let (s, e) = loc_byte_range(parsed.source, &stmts[0].location());
        return Err(bad_fragment_root(parsed, s, e));
    };
    let (s, e) = loc_byte_range(parsed.source, &call_node.location());
    if call_node.receiver().is_some()
        || call_node.name().as_slice() != b"fragment"
        || call_node.block().and_then(|b| b.as_block_node()).is_none()
    {
        return Err(bad_fragment_root(parsed, s, e));
    }
    let dsl_call = DslCall::from_call(&call_node, &parsed.index, &parsed.path, parsed.source)?;
    let dsl_ok = dsl_call.pos.is_empty()
        && dsl_call.kw.len() == 1
        && dsl_call.kw[0].0 == "dsl"
        && as_symbol(&dsl_call.kw[0].2).as_deref() == Some("ui");
    if !dsl_ok {
        return Err(frag_err(&parsed.path, parsed.source, s, e, "E-GPUI-FRAGMENT", "a GPUI fragment must say `fragment dsl: :ui do`"));
    }
    let block = dsl_call.block.as_ref().expect("checked");
    let children = block_children(block, &parsed.index, &parsed.path, parsed.source)?;
    for ch in &children {
        if ch.name == "ui" {
            let (cs, ce) = loc_byte_range(parsed.source, &ch.loc);
            return Err(frag_err(&parsed.path, parsed.source, cs, ce, "E-GPUI-FRAGMENT", "a fragment holds what a `ui` body holds, without `ui`"));
        }
    }
    Ok(children)
}

/// Return raw Prism call statements inside a `fragment dsl: :ui do ... end` file.
pub fn fragment_stmt_calls<'a>(parsed: &'a ParsedFile<'a>) -> Result<Vec<ruby_prism::CallNode<'a>>, CompileError> {
    let _ = fragment_block_calls(parsed)?;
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

fn bad_fragment_root(parsed: &ParsedFile<'_>, start: usize, end: usize) -> CompileError {
    frag_err(&parsed.path, parsed.source, start, end, "E-GPUI-FRAGMENT", "a GPUI fragment is one block: `fragment dsl: :ui do ... end`")
}

pub(crate) fn parent_dir(path: &str) -> PathBuf {
    match Path::new(path).parent() {
        Some(par) if !par.as_os_str().is_empty() => par.to_path_buf(),
        _ => PathBuf::from("."),
    }
}

fn canonical_or_abs(path: &Path) -> PathBuf {
    if let Ok(c) = std::fs::canonicalize(path) { return c; }
    if path.is_absolute() { path.to_path_buf() }
    else if let Ok(cwd) = std::env::current_dir() { cwd.join(path) }
    else { path.to_path_buf() }
}

fn validate_fragment_rel(rel: &str, cpath: &str, csrc: &str, start: usize, end: usize) -> Result<(), CompileError> {
    let p = Path::new(rel);
    let bad = rel.is_empty()
        || rel.contains("**")
        || p.is_absolute()
        || p.components().any(|c| matches!(c, Component::ParentDir | Component::RootDir | Component::Prefix(_)));
    if bad {
        return Err(frag_err(cpath, csrc, start, end, "E-GPUI-FRAGMENT-PATH", format!("fragment path `{rel}` must be relative and stay inside the app directory")));
    }
    Ok(())
}

fn ensure_contained_path(cand: &Path, root_dir: &Path, rel: &str, cpath: &str, csrc: &str, start: usize, end: usize) -> Result<(), CompileError> {
    if let (Ok(cr), Ok(cc)) = (std::fs::canonicalize(root_dir), std::fs::canonicalize(cand)) {
        if !cc.starts_with(&cr) {
            return Err(frag_err(cpath, csrc, start, end, "E-GPUI-FRAGMENT-PATH", format!("fragment path `{rel}` escapes the app directory via symlink")));
        }
    }
    Ok(())
}

fn resolve_part_files(rel: &str, dir: &Path, root_dir: &Path, cpath: &str, csrc: &str, start: usize, end: usize) -> Result<Vec<PathBuf>, CompileError> {
    validate_fragment_rel(rel, cpath, csrc, start, end)?;
    if rel.contains('*') {
        let pattern = if rel.ends_with(".rbst") || rel.ends_with(".rb") { rel.to_string() } else { format!("{rel}.rbst") };
        if Path::new(&pattern).parent().and_then(|p| p.to_str()).is_some_and(|p| p.contains('*')) {
            return Err(frag_err(cpath, csrc, start, end, "E-GPUI-FRAGMENT-PATH", format!("fragment glob `{rel}` may only use `*` in the filename")));
        }
        let pat_path = dir.join(&pattern);
        let search_dir = pat_path.parent().unwrap_or(dir);
        if search_dir.exists() {
            ensure_contained_path(search_dir, root_dir, rel, cpath, csrc, start, end)?;
        }
        let file_pat = pat_path.file_name().and_then(|s| s.to_str()).unwrap_or("");
        let mut found = Vec::new();
        if let Ok(entries) = std::fs::read_dir(search_dir) {
            for entry in entries.flatten() {
                let path = entry.path();
                if path.is_file() {
                    if let Some(name) = path.file_name().and_then(|s| s.to_str()) {
                        if wildcard_match(file_pat, name) {
                            ensure_contained_path(&path, root_dir, rel, cpath, csrc, start, end)?;
                            found.push(path);
                        }
                    }
                }
            }
        }
        found.sort();
        if found.is_empty() {
            return Err(frag_err(cpath, csrc, start, end, "E-GPUI-FRAGMENT", format!("`{rel}` matches no .rbst file in {}", dir.display())));
        }
        return Ok(found);
    }

    let base = dir.join(rel);
    for cand in [PathBuf::from(format!("{}.rbst", base.display())), PathBuf::from(format!("{}.rb", base.display())), base] {
        if cand.is_file() {
            ensure_contained_path(&cand, root_dir, rel, cpath, csrc, start, end)?;
            return Ok(vec![cand]);
        }
    }
    Err(frag_err(cpath, csrc, start, end, "E-GPUI-FRAGMENT", format!("no fragment `{rel}`: looked for {rel}.rbst and {rel}.rb in {}", dir.display())))
}

fn wildcard_match(pattern: &str, text: &str) -> bool {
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
    use std::sync::atomic::{AtomicU64, Ordering};

    static SEQ: AtomicU64 = AtomicU64::new(0);
    struct TempDir(PathBuf);
    impl TempDir {
        fn new(tag: &str) -> Self {
            let dir = std::env::temp_dir().join(format!("r2r_gpui_frag_{tag}_{}_{}", std::process::id(), SEQ.fetch_add(1, Ordering::Relaxed)));
            std::fs::create_dir_all(&dir).unwrap();
            Self(dir)
        }
        fn write(&self, rel: &str, content: &str) -> PathBuf {
            let p = self.0.join(rel);
            if let Some(par) = p.parent() { std::fs::create_dir_all(par).unwrap(); }
            std::fs::write(&p, content).unwrap();
            p
        }
    }
    impl Drop for TempDir {
        fn drop(&mut self) { let _ = std::fs::remove_dir_all(&self.0); }
    }

    #[test]
    fn loads_nested_fragments_and_sorted_globs() {
        let dir = TempDir::new("nested");
        dir.write("sub/b.rbst", "fragment dsl: :ui do\n  action :act_b do\n  end\nend\n");
        dir.write("sub/a.rbst", "fragment dsl: :ui do\n  action :act_a do\n  end\nend\n");
        dir.write("sub/notes.txt", "ignored");
        dir.write("frame.rbst", "fragment dsl: :ui do\n  require_relative \"sub/*\"\nend\n");
        let root_src = "ui \"demo\" do\n  require_relative \"frame\"\nend\n";
        let root = dir.write("app.rbst", root_src);
        let loaded = LoadedSources::load(&root.to_string_lossy(), root_src).unwrap();
        assert_eq!(loaded.files.len(), 4);
        assert!(loaded.files[1].path.ends_with("frame.rbst"));
        assert!(loaded.files[2].path.ends_with("sub/a.rbst"));
        assert!(loaded.files[3].path.ends_with("sub/b.rbst"));
    }

    #[test]
    fn refuses_fragment_cycle() {
        let dir = TempDir::new("cycle");
        dir.write("a.rbst", "fragment dsl: :ui do\n  require_relative \"b\"\nend\n");
        dir.write("b.rbst", "fragment dsl: :ui do\n  require_relative \"a\"\nend\n");
        let root_src = "ui \"cyc\" do\n  require_relative \"a\"\nend\n";
        let root = dir.write("app.rbst", root_src);
        let err = LoadedSources::load(&root.to_string_lossy(), root_src).unwrap_err();
        assert_eq!(err.diagnostics[0].code.as_deref(), Some("E-GPUI-FRAGMENT-CYCLE"));
    }

    #[test]
    fn refuses_path_traversal_and_double_star() {
        let dir = TempDir::new("path");
        let bad_up = "ui \"bad\" do\n  require_relative \"../outside\"\nend\n";
        let root = dir.write("app.rbst", bad_up);
        let err = LoadedSources::load(&root.to_string_lossy(), bad_up).unwrap_err();
        assert_eq!(err.diagnostics[0].code.as_deref(), Some("E-GPUI-FRAGMENT-PATH"));
        let bad_glob = "ui \"bad\" do\n  require_relative \"sub/**/*.rbst\"\nend\n";
        let err2 = LoadedSources::load(&root.to_string_lossy(), bad_glob).unwrap_err();
        assert_eq!(err2.diagnostics[0].code.as_deref(), Some("E-GPUI-FRAGMENT-PATH"));
    }

    #[cfg(unix)]
    #[test]
    fn refuses_symlink_escape() {
        let outside = TempDir::new("sym_out");
        let secret = outside.write("secret.rbst", "fragment dsl: :ui do\n  action :leak do\n  end\nend\n");
        let dir = TempDir::new("sym_app");
        std::os::unix::fs::symlink(&secret, dir.0.join("escaped.rbst")).unwrap();
        let root_src = "ui \"sym\" do\n  require_relative \"escaped\"\nend\n";
        let root = dir.write("app.rbst", root_src);
        let err = LoadedSources::load(&root.to_string_lossy(), root_src).unwrap_err();
        assert_eq!(err.diagnostics[0].code.as_deref(), Some("E-GPUI-FRAGMENT-PATH"));
    }
}
