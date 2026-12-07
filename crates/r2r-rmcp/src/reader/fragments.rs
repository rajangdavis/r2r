use crate::reader::decl::bad_loc;
use r2r_core::diagnostic::{CompileError, Diagnostic, Span};
use r2r_core::prism_util::{self, DslCall, ParsedFile};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Component, Path, PathBuf};

/// One source file participating in an MCP compilation unit (the main spec or a fragment).
#[derive(Debug, Clone)]
pub struct SourceUnit {
    pub path: String,
    pub source: String,
    pub is_fragment: bool,
}

/// Ordered source units plus a map from `(unit_idx, use_dsl_rel_path)` to child unit index.
pub struct LoadedUnits {
    pub units: Vec<SourceUnit>,
    pub fragment_links: BTreeMap<(usize, String), usize>,
}

fn diag_at_start(path: &str, code: &str, msg: impl Into<String>) -> Diagnostic {
    Diagnostic::at(
        path,
        Span {
            line: 1,
            col: 1,
            end_line: 1,
            end_col: 1,
        },
        code,
        msg,
    )
}

/// Resolve the project root directory from an on-disk MCP spec path.
/// Returns `None` when `path` does not exist on disk (e.g. in-memory unit tests).
pub fn resolve_project_root(path: &str) -> Option<PathBuf> {
    let p = Path::new(path);
    if !p.is_file() {
        return None;
    }
    let parent = p.parent()?;
    if parent.as_os_str().is_empty() {
        Some(PathBuf::from("."))
    } else {
        Some(parent.to_path_buf())
    }
}

/// Validate a relative asset/fragment/source path against absolute or `..` traversal.
pub fn validate_rel_path(
    diag_path: &str,
    rel: &str,
    code: &str,
    kind: &str,
) -> Result<PathBuf, CompileError> {
    if rel.is_empty() {
        return Err(CompileError::from_diagnostic(diag_at_start(
            diag_path,
            code,
            format!("{kind} path cannot be empty"),
        )));
    }
    let p = Path::new(rel);
    if p.is_absolute() {
        return Err(CompileError::from_diagnostic(diag_at_start(
            diag_path,
            code,
            format!("{kind} path `{rel}` must be relative"),
        )));
    }
    for comp in p.components() {
        match comp {
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(CompileError::from_diagnostic(diag_at_start(
                    diag_path,
                    code,
                    format!("{kind} path `{rel}` must not escape project root"),
                )));
            }
            Component::CurDir | Component::Normal(_) => {}
        }
    }
    Ok(p.to_path_buf())
}

/// Resolve a relative file under `app_root`, rejecting missing files and symlink escapes.
pub fn resolve_contained_file(
    app_root: &Path,
    diag_path: &str,
    rel: &str,
    code: &str,
    kind: &str,
) -> Result<(PathBuf, PathBuf), CompileError> {
    let rel_buf = validate_rel_path(diag_path, rel, code, kind)?;
    let full = app_root.join(&rel_buf);
    if !full.is_file() {
        return Err(CompileError::from_diagnostic(diag_at_start(
            diag_path,
            code,
            format!("missing {kind} file `{rel}`"),
        )));
    }
    let canon_root = std::fs::canonicalize(app_root).map_err(|e| {
        CompileError::from_diagnostic(diag_at_start(
            diag_path,
            code,
            format!("failed to resolve project root: {e}"),
        ))
    })?;
    let canon = std::fs::canonicalize(&full).map_err(|e| {
        CompileError::from_diagnostic(diag_at_start(
            diag_path,
            code,
            format!("failed to resolve {kind} file `{rel}`: {e}"),
        ))
    })?;
    if !canon.starts_with(&canon_root) {
        return Err(CompileError::from_diagnostic(diag_at_start(
            diag_path,
            code,
            format!("{kind} path `{rel}` escapes project root via symlink"),
        )));
    }
    Ok((full, canon))
}

/// Load the main spec and recursively expand all `use_dsl "path"` fragments into `LoadedUnits`.
pub fn load_units(
    app_root: Option<&Path>,
    main_path: &str,
    main_source: &str,
    use_dsls: &mut Vec<String>,
) -> Result<LoadedUnits, CompileError> {
    let mut loaded = LoadedUnits {
        units: vec![SourceUnit {
            path: main_path.to_string(),
            source: main_source.to_string(),
            is_fragment: false,
        }],
        fragment_links: BTreeMap::new(),
    };
    let mut active_stack = BTreeSet::new();
    if let Some(root) = app_root {
        if let Ok(main_canon) = std::fs::canonicalize(main_path) {
            active_stack.insert(main_canon);
        }
        let mut expanded_cache: BTreeMap<PathBuf, usize> = BTreeMap::new();
        expand_unit_use_dsls(
            root,
            0,
            &mut loaded,
            use_dsls,
            &mut active_stack,
            &mut expanded_cache,
        )?;
    } else {
        // Synthetic / in-memory unit: validate relative paths and record `use_dsl` names only.
        let rels = scan_unit_use_dsls(main_path, main_source, false)?;
        for rel in rels {
            validate_rel_path(main_path, &rel, "E-RMCP-FRAGMENT-IO", "`use_dsl`")?;
            use_dsls.push(rel);
        }
    }
    Ok(loaded)
}

fn expand_unit_use_dsls(
    app_root: &Path,
    unit_idx: usize,
    loaded: &mut LoadedUnits,
    use_dsls: &mut Vec<String>,
    active_stack: &mut BTreeSet<PathBuf>,
    expanded_cache: &mut BTreeMap<PathBuf, usize>,
) -> Result<(), CompileError> {
    let (unit_path, unit_src, is_frag) = {
        let u = &loaded.units[unit_idx];
        (u.path.clone(), u.source.clone(), u.is_fragment)
    };
    let rels = scan_unit_use_dsls(&unit_path, &unit_src, is_frag)?;
    for rel in rels {
        let (full, canon) = resolve_contained_file(
            app_root,
            &unit_path,
            &rel,
            "E-RMCP-FRAGMENT-IO",
            "`use_dsl`",
        )?;
        if active_stack.contains(&canon) {
            return Err(CompileError::from_diagnostic(diag_at_start(
                &unit_path,
                "E-RMCP-FRAGMENT-CYCLE",
                format!("cyclic `use_dsl` fragment include `{rel}`"),
            )));
        }
        use_dsls.push(rel.clone());
        if let Some(&existing_idx) = expanded_cache.get(&canon) {
            loaded.fragment_links.insert((unit_idx, rel), existing_idx);
            continue;
        }
        let frag_src = std::fs::read_to_string(&full).map_err(|e| {
            CompileError::from_diagnostic(diag_at_start(
                &unit_path,
                "E-RMCP-FRAGMENT-IO",
                format!("failed to read `use_dsl` fragment `{rel}`: {e}"),
            ))
        })?;
        let frag_path = full.to_string_lossy().into_owned();
        validate_fragment_wrapper(&frag_path, &frag_src)?;
        let child_idx = loaded.units.len();
        loaded.units.push(SourceUnit {
            path: frag_path,
            source: frag_src,
            is_fragment: true,
        });
        loaded.fragment_links.insert((unit_idx, rel), child_idx);
        expanded_cache.insert(canon.clone(), child_idx);
        active_stack.insert(canon.clone());
        expand_unit_use_dsls(
            app_root,
            child_idx,
            loaded,
            use_dsls,
            active_stack,
            expanded_cache,
        )?;
        active_stack.remove(&canon);
    }
    Ok(())
}

fn validate_fragment_wrapper(path: &str, source: &str) -> Result<(), CompileError> {
    let parsed = ParsedFile::parse(path, source)?;
    let top = parsed.top_level_calls()?;
    if top.len() != 1 {
        return Err(CompileError::from_diagnostic(diag_at_start(
            path,
            "E-RMCP-FRAGMENT",
            "fragment file must contain a single top-level `fragment dsl: :mcp do ... end` block",
        )));
    }
    let root = &top[0];
    if root.name != "fragment" {
        return Err(bad_loc(
            path,
            source,
            &root.loc,
            "E-RMCP-FRAGMENT",
            format!("expected top-level `fragment` declaration, found `{}`", root.name),
        ));
    }
    if let Some(dsl_node) = root.kw_get("dsl") {
        let dsl_val = prism_util::as_symbol_or_string(dsl_node).ok_or_else(|| {
            bad_loc(
                path,
                source,
                &dsl_node.location(),
                "E-RMCP-FRAGMENT",
                "`fragment dsl:` expects a symbol or string",
            )
        })?;
        if dsl_val != "mcp" {
            return Err(bad_loc(
                path,
                source,
                &dsl_node.location(),
                "E-RMCP-FRAGMENT",
                format!("unsupported fragment `dsl: :{dsl_val}` (expected `:mcp`)"),
            ));
        }
    }
    if root.block.is_none() {
        return Err(bad_loc(
            path,
            source,
            &root.loc,
            "E-RMCP-FRAGMENT",
            "`fragment` requires a `do ... end` block",
        ));
    }
    Ok(())
}

fn scan_unit_use_dsls(
    path: &str,
    source: &str,
    is_fragment: bool,
) -> Result<Vec<String>, CompileError> {
    let parsed = ParsedFile::parse(path, source)?;
    let top = parsed.top_level_calls()?;
    let Some(root) = top.first() else {
        return Ok(Vec::new());
    };
    let expected_root = if is_fragment { "fragment" } else { "mcp" };
    if root.name != expected_root {
        return Ok(Vec::new());
    }
    let Some(ref block) = root.block else {
        return Ok(Vec::new());
    };
    let Some(body) = block.body() else {
        return Ok(Vec::new());
    };
    let Some(stmts) = body.as_statements_node() else {
        return Ok(Vec::new());
    };
    let mut out = Vec::new();
    for node in stmts.body().iter() {
        let Some(call) = node.as_call_node() else {
            continue;
        };
        if call.receiver().is_some() || call.name().as_slice() != b"use_dsl" {
            continue;
        }
        let dsl = DslCall::from_call(&call, &parsed.index, path, source)?;
        let rel = dsl
            .pos
            .first()
            .and_then(prism_util::as_string)
            .ok_or_else(|| {
                bad_loc(
                    path,
                    source,
                    &dsl.loc,
                    "E-SYNTAX",
                    "`use_dsl` requires a relative path string",
                )
            })?;
        out.push(rel);
    }
    Ok(out)
}

pub struct DeclEntry<'a> {
    pub unit_idx: usize,
    pub raw: ruby_prism::CallNode<'a>,
    pub dsl: DslCall<'a>,
}

pub fn flatten_unit_decls<'a>(
    unit_idx: usize,
    parsed_units: &'a [ParsedFile<'a>],
    links: &BTreeMap<(usize, String), usize>,
    known_decls: &[&str],
    out: &mut Vec<DeclEntry<'a>>,
) -> Result<(), CompileError> {
    let parsed = &parsed_units[unit_idx];
    let top = parsed.top_level_calls()?;
    let Some(root) = top.first() else { return Ok(()); };
    let Some(ref root_block) = root.block else { return Ok(()); };
    let raw_calls = collect_block_call_nodes(root_block, &parsed.index, &parsed.path, parsed.source)?;
    for raw in raw_calls {
        let dsl = DslCall::from_call(&raw, &parsed.index, &parsed.path, parsed.source)?;
        if !known_decls.contains(&dsl.name.as_str()) {
            return Err(crate::reader::decl::bad_suggest(
                &parsed.path,
                parsed.source,
                &dsl.loc,
                "E-DECL",
                format!("unknown declaration `{}` inside `mcp`", dsl.name),
                &dsl.name,
                known_decls.iter().copied(),
            ));
        }
        if dsl.name == "use_dsl" {
            let rel = dsl.pos.first().and_then(prism_util::as_string).ok_or_else(|| {
                bad_loc(&parsed.path, parsed.source, &dsl.loc, "E-SYNTAX", "`use_dsl` requires a path string")
            })?;
            if let Some(&child_idx) = links.get(&(unit_idx, rel)) {
                flatten_unit_decls(child_idx, parsed_units, links, known_decls, out)?;
            }
            continue;
        }
        out.push(DeclEntry { unit_idx, raw, dsl });
    }
    Ok(())
}

pub fn collect_block_call_nodes<'a>(
    block: &ruby_prism::BlockNode<'a>,
    index: &r2r_core::diagnostic::LineIndex,
    path: &str,
    source: &'a str,
) -> Result<Vec<ruby_prism::CallNode<'a>>, CompileError> {
    let Some(body) = block.body() else { return Ok(Vec::new()); };
    let Some(stmts) = body.as_statements_node() else {
        let span = prism_util::node_token_span(index, source, &body.location());
        return Err(CompileError::from_diagnostic(Diagnostic::at(
            path, span, "E-SYNTAX", "expected a list of DSL calls inside `mcp` block",
        )));
    };
    let mut out = Vec::new();
    for node in stmts.body().iter() {
        let Some(call) = node.as_call_node() else {
            let span = prism_util::node_token_span(index, source, &node.location());
            return Err(CompileError::from_diagnostic(Diagnostic::at(
                path, span, "E-SYNTAX", "expected a DSL call statement",
            )));
        };
        out.push(call);
    }
    Ok(out)
}
