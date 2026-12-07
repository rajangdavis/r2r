use r2r_core::diagnostic::{CompileError, Diagnostic};
use r2r_core::prism_util::{as_string, as_symbol, block_children, loc_byte_range, DslCall, ParsedFile};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Component, Path, PathBuf};

/// One loaded source file (root app or `fragment dsl: :tui` file).
#[derive(Debug, Clone)]
pub struct LoadedFile {
    pub path: String,
    pub source: String,
    pub dir: PathBuf,
}

/// Owned source buffers for a root TUI file and all recursively included fragments.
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
        Ok(Self {
            files,
            frag_map: loaded.frag_map.clone(),
        })
    }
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
        let mut included: BTreeSet<PathBuf> = BTreeSet::new();
        included.insert(canonical_or_abs(Path::new(root_path)));

        let parsed = ParsedFile::parse(root_path, root_source)?;
        let Some(program) = parsed.result().node().as_program_node() else {
            return Ok(loaded);
        };
        let stmts: Vec<ruby_prism::Node<'_>> = program.statements().body().iter().collect();
        if stmts.len() != 1 {
            return Ok(loaded);
        }
        let Some(call_node) = stmts[0].as_call_node() else {
            return Ok(loaded);
        };
        if call_node.receiver().is_some() || call_node.name().as_slice() != b"tui" {
            return Ok(loaded);
        }
        let Some(block) = call_node.block().and_then(|b| b.as_block_node()) else {
            return Ok(loaded);
        };

        let calls = block_children(&block, &parsed.index, &parsed.path, parsed.source)?;
        let reqs = extract_requires(&parsed, &calls)?;
        drop(calls);
        drop(parsed);

        for req in reqs {
            loaded.load_require(0, req, &mut included)?;
        }
        Ok(loaded)
    }

    fn load_require(
        &mut self,
        caller_idx: usize,
        req: RequireCall,
        included: &mut BTreeSet<PathBuf>,
    ) -> Result<(), CompileError> {
        let root_dir = self.files[0].dir.clone();
        let caller_dir = self.files[caller_idx].dir.clone();
        let resolved = resolve_part_files(
            &req.rel,
            &caller_dir,
            &root_dir,
            &self.files[caller_idx].path,
            &self.files[caller_idx].source,
            req.start,
            req.end,
        )?;
        let mut child_indices = Vec::with_capacity(resolved.len());

        for file_path in resolved {
            let canon = canonical_or_abs(&file_path);
            let display = file_path.to_string_lossy().into_owned();
            if !included.insert(canon) {
                return Err(Diagnostic::bad(
                    &self.files[caller_idx].path,
                    &self.files[caller_idx].source,
                    req.start,
                    req.end,
                    "E-TUI-FRAGMENT",
                    format!("{} ({display}) is already included in the app", req.rel),
                    None,
                    std::iter::empty::<&str>(),
                ));
            }
            let src = std::fs::read_to_string(&file_path).map_err(|e| {
                Diagnostic::bad(
                    &self.files[caller_idx].path,
                    &self.files[caller_idx].source,
                    req.start,
                    req.end,
                    "E-TUI-FRAGMENT",
                    format!("cannot read fragment `{display}`: {e}"),
                    None,
                    std::iter::empty::<&str>(),
                )
            })?;
            let dir = parent_dir(&display);
            let child_idx = self.files.len();
            self.files.push(LoadedFile {
                path: display.clone(),
                source: src,
                dir,
            });
            child_indices.push(child_idx);

            let nested_reqs = {
                let pf =
                    ParsedFile::parse(&self.files[child_idx].path, &self.files[child_idx].source)?;
                let calls = fragment_block_calls(&pf)?;
                extract_requires(&pf, &calls)?
            };
            for nested in nested_reqs {
                self.load_require(child_idx, nested, included)?;
            }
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

fn extract_requires(
    parsed: &ParsedFile<'_>,
    calls: &[DslCall<'_>],
) -> Result<Vec<RequireCall>, CompileError> {
    let mut out = Vec::new();
    for c in calls {
        if c.name != "require_relative" {
            continue;
        }
        let (start, end) = loc_byte_range(parsed.source, &c.loc);
        if c.pos.len() != 1 || !c.kw.is_empty() || c.block.is_some() {
            return Err(Diagnostic::bad(
                &parsed.path,
                parsed.source,
                start,
                end,
                "E-TUI-FRAGMENT",
                "`require_relative \"part\"` takes one string path",
                None,
                std::iter::empty::<&str>(),
            ));
        }
        let Some(rel) = as_string(&c.pos[0]) else {
            let (as_start, as_end) = loc_byte_range(parsed.source, &c.pos[0].location());
            return Err(Diagnostic::bad(
                &parsed.path,
                parsed.source,
                as_start,
                as_end,
                "E-TUI-FRAGMENT",
                "the path must be a string literal",
                None,
                std::iter::empty::<&str>(),
            ));
        };
        out.push(RequireCall { rel, start, end });
    }
    Ok(out)
}

/// Validate that a parsed fragment file is a single `fragment dsl: :tui do ... end` block
/// and return its top-level DSL calls.
pub fn fragment_block_calls<'a>(
    parsed: &'a ParsedFile<'a>,
) -> Result<Vec<DslCall<'a>>, CompileError> {
    let Some(program) = parsed.result().node().as_program_node() else {
        return Err(bad_fragment_root(parsed, 0, 0));
    };
    let stmts: Vec<ruby_prism::Node<'a>> = program.statements().body().iter().collect();
    if stmts.len() != 1 {
        let (s, e) = stmts
            .first()
            .map(|n| loc_byte_range(parsed.source, &n.location()))
            .unwrap_or((0, 0));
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
        && as_symbol(&dsl_call.kw[0].2).as_deref() == Some("tui");
    if !dsl_ok {
        return Err(Diagnostic::bad(
            &parsed.path,
            parsed.source,
            s,
            e,
            "E-TUI-FRAGMENT",
            "a tui fragment must say `fragment dsl: :tui do`",
            None,
            std::iter::empty::<&str>(),
        ));
    }
    let block = dsl_call.block.as_ref().expect("checked");
    let children = block_children(block, &parsed.index, &parsed.path, parsed.source)?;
    for ch in &children {
        if ch.name == "tui" {
            let (cs, ce) = loc_byte_range(parsed.source, &ch.loc);
            return Err(Diagnostic::bad(
                &parsed.path,
                parsed.source,
                cs,
                ce,
                "E-TUI-FRAGMENT",
                "a fragment holds what a `tui` body holds, without `tui`",
                None,
                std::iter::empty::<&str>(),
            ));
        }
    }
    Ok(children)
}

fn bad_fragment_root(parsed: &ParsedFile<'_>, start: usize, end: usize) -> CompileError {
    Diagnostic::bad(
        &parsed.path,
        parsed.source,
        start,
        end,
        "E-TUI-FRAGMENT",
        "a tui fragment is one block: `fragment dsl: :tui do ... end`",
        None,
        std::iter::empty::<&str>(),
    )
}

fn parent_dir(path: &str) -> PathBuf {
    let p = Path::new(path);
    match p.parent() {
        Some(par) if !par.as_os_str().is_empty() => par.to_path_buf(),
        _ => PathBuf::from("."),
    }
}

fn canonical_or_abs(path: &Path) -> PathBuf {
    if let Ok(c) = std::fs::canonicalize(path) {
        return c;
    }
    if path.is_absolute() {
        path.to_path_buf()
    } else if let Ok(cwd) = std::env::current_dir() {
        cwd.join(path)
    } else {
        path.to_path_buf()
    }
}

fn validate_fragment_rel(
    rel: &str,
    caller_path: &str,
    caller_source: &str,
    start: usize,
    end: usize,
) -> Result<(), CompileError> {
    let p = Path::new(rel);
    let bad = rel.is_empty()
        || p.is_absolute()
        || p.components().any(|c| {
            matches!(
                c,
                Component::ParentDir | Component::RootDir | Component::Prefix(_)
            )
        });
    if bad {
        return Err(Diagnostic::bad(
            caller_path,
            caller_source,
            start,
            end,
            "E-TUI-FRAGMENT",
            format!("fragment path `{rel}` must be relative and stay inside the app directory"),
            None,
            std::iter::empty::<&str>(),
        ));
    }
    Ok(())
}

fn ensure_contained_file(
    cand: &Path,
    root_dir: &Path,
    rel: &str,
    caller_path: &str,
    caller_source: &str,
    start: usize,
    end: usize,
) -> Result<(), CompileError> {
    if let (Ok(canon_root), Ok(canon_cand)) =
        (std::fs::canonicalize(root_dir), std::fs::canonicalize(cand))
    {
        if !canon_cand.starts_with(&canon_root) {
            return Err(Diagnostic::bad(
                caller_path,
                caller_source,
                start,
                end,
                "E-TUI-FRAGMENT",
                format!("fragment path `{rel}` escapes the app directory via symlink"),
                None,
                std::iter::empty::<&str>(),
            ));
        }
    }
    Ok(())
}

fn resolve_part_files(
    rel: &str,
    dir: &Path,
    root_dir: &Path,
    caller_path: &str,
    caller_source: &str,
    start: usize,
    end: usize,
) -> Result<Vec<PathBuf>, CompileError> {
    validate_fragment_rel(rel, caller_path, caller_source, start, end)?;
    if rel.contains('*') {
        let pattern = if rel.ends_with(".rbst") || rel.ends_with(".rb") {
            rel.to_string()
        } else {
            format!("{rel}.rbst")
        };
        if Path::new(&pattern)
            .parent()
            .and_then(|p| p.to_str())
            .is_some_and(|p| p.contains('*'))
        {
            return Err(Diagnostic::bad(
                caller_path,
                caller_source,
                start,
                end,
                "E-TUI-FRAGMENT",
                format!("fragment glob `{rel}` may only use `*` in the filename"),
                None,
                std::iter::empty::<&str>(),
            ));
        }
        let pat_path = dir.join(&pattern);
        let search_dir = pat_path.parent().unwrap_or(dir);
        let file_pat = pat_path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("");
        let mut found = Vec::new();
        if let Ok(entries) = std::fs::read_dir(search_dir) {
            for entry in entries.flatten() {
                let path = entry.path();
                if path.is_file() {
                    if let Some(name) = path.file_name().and_then(|s| s.to_str()) {
                        if wildcard_match(file_pat, name) {
                            ensure_contained_file(
                                &path,
                                root_dir,
                                rel,
                                caller_path,
                                caller_source,
                                start,
                                end,
                            )?;
                            found.push(path);
                        }
                    }
                }
            }
        }
        found.sort();
        if found.is_empty() {
            return Err(Diagnostic::bad(
                caller_path,
                caller_source,
                start,
                end,
                "E-TUI-FRAGMENT",
                format!("`{rel}` matches no .rbst file in {}", dir.display()),
                None,
                std::iter::empty::<&str>(),
            ));
        }
        return Ok(found);
    }

    let base = dir.join(rel);
    let candidates = [
        PathBuf::from(format!("{}.rbst", base.display())),
        PathBuf::from(format!("{}.rb", base.display())),
        base,
    ];
    for cand in candidates {
        if cand.is_file() {
            ensure_contained_file(&cand, root_dir, rel, caller_path, caller_source, start, end)?;
            return Ok(vec![cand]);
        }
    }
    Err(Diagnostic::bad(
        caller_path,
        caller_source,
        start,
        end,
        "E-TUI-FRAGMENT",
        format!(
            "no fragment `{rel}`: looked for {rel}.rbst and {rel}.rb in {}",
            dir.display()
        ),
        None,
        std::iter::empty::<&str>(),
    ))
}

fn wildcard_match(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    let (mut pi, mut ti) = (0usize, 0usize);
    let mut star_pi: Option<usize> = None;
    let mut star_ti = 0usize;
    while ti < t.len() {
        if pi < p.len() && p[pi] == t[ti] {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star_pi = Some(pi);
            pi += 1;
            star_ti = ti;
        } else if let Some(sp) = star_pi {
            pi = sp + 1;
            star_ti += 1;
            ti = star_ti;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}
