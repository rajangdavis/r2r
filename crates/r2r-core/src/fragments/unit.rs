//! Shared use_dsl unit-fragment loader for r2r-clap and r2r-rmcp.

use crate::diagnostic::{CompileError, Diagnostic, LineIndex, Span};
use crate::embed::EmbeddedFileSpec;
use crate::fragments::{canonical_or_abs, parent_dir, read_source_file, resolve_contained_file, resolve_project_root, source_file_exists, validate_rel_path};
use crate::prism_util::{as_string, as_symbol_or_string, loc_byte_range, DslCall, ParsedFile};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

pub const SHARED_FRAGMENT_DECLS: &[&str] =
    &["helper", "enum", "newtype", "struct", "module", "embed_file", "use_dsl"];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnitFragmentKind { Root, Domain, Shared }

#[derive(Debug, Clone)]
pub struct UnitSource { pub path: String, pub source: String, pub kind: UnitFragmentKind, pub use_dsls: Vec<String> }

#[derive(Debug, Clone, Copy)]
pub struct UnitFragmentConfig<'a> {
    pub root_keyword: &'static str,
    pub allowed_fragment_dsls: &'a [&'a str],
    pub top_level_root_wrappers: &'a [&'a str],
    pub recurse_use_dsl_blocks: &'a [&'a str],
    pub err_code: &'static str,
    pub cycle_code: &'static str,
    pub path_code: &'static str,
    pub label: &'static str,
    pub allow_unit_dir_fallback: bool,
    pub dedup_use_dsls: bool,
    pub eager_validate_shared: bool,
}

fn diag_at_start(path: &str, code: &str, msg: impl Into<String>) -> CompileError {
    CompileError::from_diagnostic(Diagnostic::at(path, Span { line: 1, col: 1, end_line: 1, end_col: 1 }, code, msg))
}

fn bad_loc(path: &str, source: &str, loc: &ruby_prism::Location<'_>, code: &str, msg: impl Into<String>) -> CompileError {
    let (s, e) = loc_byte_range(source, loc);
    Diagnostic::bad(path, source, s, e, code, msg, None, std::iter::empty::<&str>())
}

pub fn is_shared_stmt_allowed(stmt: &ruby_prism::Node<'_>) -> bool {
    if stmt.as_module_node().is_some() { return true; }
    let Some(call) = stmt.as_call_node() else { return false };
    let name = String::from_utf8_lossy(call.name().as_slice());
    let name: &str = &name;
    SHARED_FRAGMENT_DECLS.contains(&name)
}

pub fn validate_shared_block_stmts(path: &str, source: &str, block: &ruby_prism::BlockNode<'_>, err_code: &str) -> Result<(), CompileError> {
    let Some(stmts) = block.body().and_then(|b| b.as_statements_node()) else { return Ok(()) };
    for stmt in stmts.body().iter() {
        if is_shared_stmt_allowed(&stmt) { continue; }
        if let Some(call) = stmt.as_call_node() {
            let name = String::from_utf8_lossy(call.name().as_slice()).into_owned();
            let (s, e) = loc_byte_range(source, &call.location());
            return Err(Diagnostic::bad(path, source, s, e, err_code,
                format!("declaration '{}' is not allowed inside a shared fragment (allowed: {})", name, SHARED_FRAGMENT_DECLS.join(", ")),
                Some(&name), SHARED_FRAGMENT_DECLS.iter().copied()));
        }
        let (s, e) = loc_byte_range(source, &stmt.location());
        return Err(Diagnostic::bad(path, source, s, e, err_code,
            "expected a shared declaration inside a shared fragment", None, std::iter::empty::<&str>()));
    }
    Ok(())
}

pub fn load_units(root_path: &str, root_source: &str, cfg: &UnitFragmentConfig<'_>) -> Result<Vec<UnitSource>, CompileError> {
    let root_rels = scan_unit_use_dsls(root_path, root_source, cfg)?;
    let mut units = vec![UnitSource {
        path: root_path.to_string(),
        source: root_source.to_string(),
        kind: UnitFragmentKind::Root,
        use_dsls: root_rels.clone(),
    }];
    let Some(app_root) = resolve_project_root(root_path) else {
        for rel in &root_rels { validate_rel_path(root_path, rel, cfg.path_code, "use_dsl")?; }
        return Ok(units);
    };
    let mut active = BTreeSet::new();
    active.insert(canonical_or_abs(Path::new(root_path)));
    let mut cache = BTreeMap::new();
    expand_unit_use_dsls(0, &app_root, &mut units, &mut active, &mut cache, cfg)?;
    Ok(units)
}

fn scan_unit_use_dsls(path: &str, source: &str, cfg: &UnitFragmentConfig<'_>) -> Result<Vec<String>, CompileError> {
    let parsed = ParsedFile::parse(path, source)?;
    let top = parsed.top_level_calls()?;
    let Some(root) = top.first() else { return Ok(Vec::new()) };
    if !(root.name == "fragment" || root.name == cfg.root_keyword
        || cfg.top_level_root_wrappers.contains(&root.name.as_str())) {
        return Ok(Vec::new());
    }
    let Some(ref block) = root.block else { return Ok(Vec::new()) };
    let mut out = Vec::new();
    collect_use_dsls(&parsed, block, cfg, &mut out)?;
    apply_dedup(out, cfg.dedup_use_dsls)
}

fn apply_dedup(rels: Vec<String>, dedup: bool) -> Result<Vec<String>, CompileError> {
    if !dedup { return Ok(rels); }
    let mut seen = BTreeSet::new();
    Ok(rels.into_iter().filter(|r| seen.insert(r.clone())).collect())
}

fn collect_use_dsls(parsed: &ParsedFile<'_>, block: &ruby_prism::BlockNode<'_>, cfg: &UnitFragmentConfig<'_>, out: &mut Vec<String>) -> Result<(), CompileError> {
    let Some(stmts) = block.body().and_then(|b| b.as_statements_node()) else { return Ok(()) };
    for node in stmts.body().iter() {
        let Some(call) = node.as_call_node() else { continue };
        if call.receiver().is_some() { continue; }
        let name = String::from_utf8_lossy(call.name().as_slice()).into_owned();
        if name == "use_dsl" {
            let dsl = DslCall::from_call(&call, &parsed.index, &parsed.path, parsed.source)?;
            if dsl.block.is_some() || !dsl.kw.is_empty() || dsl.pos.len() != 1 {
                return Err(bad_loc(&parsed.path, parsed.source, &dsl.loc, cfg.err_code, "use_dsl requires a single relative path string"));
            }
            let rel = as_string(&dsl.pos[0]).ok_or_else(|| bad_loc(&parsed.path, parsed.source, &dsl.pos[0].location(), cfg.err_code, "use_dsl requires a relative path string literal"))?;
            out.push(rel);
        } else if cfg.recurse_use_dsl_blocks.contains(&name.as_str()) {
            if let Some(inner) = call.block().and_then(|b| b.as_block_node()) {
                collect_use_dsls(parsed, &inner, cfg, out)?;
            }
        }
    }
    Ok(())
}

fn validate_fragment_wrapper(path: &str, source: &str, cfg: &UnitFragmentConfig<'_>) -> Result<UnitFragmentKind, CompileError> {
    let parsed = ParsedFile::parse(path, source)?;
    let top = parsed.top_level_calls()?;
    if top.len() != 1 {
        return Err(diag_at_start(path, cfg.err_code, format!(
            "fragment file must contain a single top-level block (fragment dsl: :{} or :shared)", cfg.root_keyword)));
    }
    let root = &top[0];
    if root.name != "fragment" {
        if cfg.top_level_root_wrappers.contains(&root.name.as_str()) && root.name != cfg.root_keyword {
            if root.block.is_none() {
                return Err(bad_loc(path, source, &root.loc, cfg.err_code, format!("'{}' fragment requires a do ... end block", root.name)));
            }
            return Ok(UnitFragmentKind::Domain);
        }
        return Err(bad_loc(path, source, &root.loc, cfg.err_code, format!("expected top-level fragment declaration, found '{}'", root.name)));
    }
    let Some(dsl_node) = root.kw_get("dsl") else {
        return Err(bad_loc(path, source, &root.loc, cfg.err_code, format!("fragment requires dsl: :{} or dsl: :shared", cfg.root_keyword)));
    };
    let dsl_val = as_symbol_or_string(dsl_node).ok_or_else(|| bad_loc(path, source, &dsl_node.location(), cfg.err_code, "fragment dsl: expects a symbol or string"))?;
    if !cfg.allowed_fragment_dsls.contains(&dsl_val.as_str()) {
        return Err(bad_loc(path, source, &dsl_node.location(), cfg.err_code,
            format!("unsupported fragment dsl: :{dsl_val} (allowed: {})", cfg.allowed_fragment_dsls.join(", "))));
    }
    let Some(ref block) = root.block else {
        return Err(bad_loc(path, source, &root.loc, cfg.err_code, "fragment requires a do ... end block"));
    };
    if dsl_val == "shared" {
        if cfg.eager_validate_shared { validate_shared_block_stmts(path, source, block, cfg.err_code)?; }
        return Ok(UnitFragmentKind::Shared);
    }
    Ok(UnitFragmentKind::Domain)
}

fn resolve_unit_use_dsl_path(app_root: &Path, unit_path: &str, rel: &str, cfg: &UnitFragmentConfig<'_>) -> Result<(PathBuf, PathBuf), CompileError> {
    if cfg.allow_unit_dir_fallback {
        let unit_dir = resolve_project_root(unit_path).unwrap_or_else(|| parent_dir(unit_path));
        if unit_dir != app_root {
            if let Ok(rel_buf) = validate_rel_path(unit_path, rel, cfg.path_code, "use_dsl") {
                if source_file_exists(&unit_dir.join(&rel_buf)) {
                    return resolve_contained_file(&unit_dir, unit_path, rel, cfg.path_code, "use_dsl");
                }
            }
        }
    }
    resolve_contained_file(app_root, unit_path, rel, cfg.path_code, "use_dsl")
}

fn expand_unit_use_dsls(unit_idx: usize, app_root: &Path, units: &mut Vec<UnitSource>, active: &mut BTreeSet<PathBuf>, cache: &mut BTreeMap<PathBuf, usize>, cfg: &UnitFragmentConfig<'_>) -> Result<(), CompileError> {
    let (unit_path, kind) = { let u = &units[unit_idx]; (u.path.clone(), u.kind) };
    let rels = units[unit_idx].use_dsls.clone();
    for rel in rels {
        let (full, canon) = resolve_unit_use_dsl_path(app_root, &unit_path, &rel, cfg)?;
        if active.contains(&canon) {
            return Err(diag_at_start(&unit_path, cfg.cycle_code, format!("cyclic use_dsl fragment include '{rel}'")));
        }
        if let Some(&existing) = cache.get(&canon) {
            if kind == UnitFragmentKind::Shared && units[existing].kind != UnitFragmentKind::Shared {
                return Err(shared_include_err(&unit_path, cfg, &rel));
            }
            continue;
        }
        let frag_src = read_source_file(&full).map_err(|e| {
            diag_at_start(&unit_path, cfg.path_code, format!("failed to read use_dsl fragment '{rel}': {e}"))
        })?;
        let frag_path = full.to_string_lossy().into_owned();
        let frag_kind = validate_fragment_wrapper(&frag_path, &frag_src, cfg)?;
        if kind == UnitFragmentKind::Shared && frag_kind != UnitFragmentKind::Shared {
            return Err(shared_include_err(&unit_path, cfg, &rel));
        }
        let child_rels = scan_unit_use_dsls(&frag_path, &frag_src, cfg)?;
        let child_idx = units.len();
        units.push(UnitSource { path: frag_path, source: frag_src, kind: frag_kind, use_dsls: child_rels });
        cache.insert(canon.clone(), child_idx);
        active.insert(canon.clone());
        expand_unit_use_dsls(child_idx, app_root, units, active, cache, cfg)?;
        active.remove(&canon);
    }
    Ok(())
}

fn shared_include_err(unit_path: &str, cfg: &UnitFragmentConfig<'_>, rel: &str) -> CompileError {
    diag_at_start(unit_path, cfg.err_code, format!("a shared fragment cannot include non-shared fragment '{rel}'"))
}

pub fn parse_unit_embed_file(unit_path: &str, unit_source: &str, index: &LineIndex, call: &DslCall<'_>, app_root: Option<&Path>, existing: &[EmbeddedFileSpec], dup_code: &str, virtual_skip: bool) -> Result<EmbeddedFileSpec, CompileError> {
    let mut spec = crate::embed::parse_embed_file_call(unit_path, unit_source, call, index)?;
    if existing.iter().any(|e| e.as_name == spec.as_name) {
        return Err(bad_loc(unit_path, unit_source, &call.loc, dup_code, format!("duplicate embed_file symbol ':{}'", spec.as_name)));
    }
    if virtual_skip {
        if let Some(dir) = resolve_project_root(unit_path) {
            crate::embed::load_embedded_file_with_fallback(&dir, app_root, &mut spec, unit_path)?;
        }
    } else {
        let dir = resolve_project_root(unit_path).unwrap_or_else(|| parent_dir(unit_path));
        crate::embed::load_embedded_file_with_fallback(&dir, app_root, &mut spec, unit_path)?;
    }
    Ok(spec)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn clap_cfg() -> UnitFragmentConfig<'static> {
        UnitFragmentConfig {
            root_keyword: "cli", allowed_fragment_dsls: &["cli", "shared"], top_level_root_wrappers: &["cli"],
            recurse_use_dsl_blocks: &[], err_code: "E-CLI-FRAGMENT", cycle_code: "E-CLI-FRAGMENT-CYCLE",
            path_code: "E-CLI-FRAGMENT-IO", label: "CLI", allow_unit_dir_fallback: true,
            dedup_use_dsls: true, eager_validate_shared: false,
        }
    }

    fn project(tag: &str, files: &[(&str, &str)]) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("r2r_unit_{tag}_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        for (name, src) in files { std::fs::write(dir.join(name), src).unwrap(); }
        dir
    }

    fn load(dir: &Path, src: &str, cfg: &UnitFragmentConfig<'_>) -> Result<Vec<UnitSource>, CompileError> {
        std::fs::write(dir.join("app.rbst"), src).unwrap();
        load_units(&dir.join("app.rbst").to_string_lossy(), src, cfg)
    }

    #[test]
    fn loads_shared_fragment_with_module_struct_and_helper() {
        let dir = project("shared_ok", &[("shared.rb", "fragment dsl: :shared do\n  module PortRails\n    def self.analyze(x)\n      x\n    end\n  end\n  struct :Inventory do\n    field :name, :string\n  end\n  helper :tally do\n    1\n  end\nend\n")]);
        let cfg = UnitFragmentConfig { eager_validate_shared: true, ..clap_cfg() };
        let units = load(&dir, "cli do\n  use_dsl \"shared.rb\"\nend\n", &cfg).unwrap();
        assert_eq!(units.len(), 2);
        assert_eq!(units[1].kind, UnitFragmentKind::Shared);
        assert_eq!(units[0].use_dsls, vec!["shared.rb".to_string()]);
    }

    #[test]
    fn rejects_cycles_traversal_and_disallowed_shared_decls() {
        let cyc = project("cycle", &[
            ("a.rb", "fragment dsl: :cli do\n  use_dsl \"b.rb\"\nend\n"),
            ("b.rb", "fragment dsl: :cli do\n  use_dsl \"a.rb\"\nend\n"),
        ]);
        let err = load(&cyc, "cli do\n  use_dsl \"a.rb\"\nend\n", &clap_cfg()).unwrap_err();
        assert_eq!(err.diagnostics[0].code.as_deref(), Some("E-CLI-FRAGMENT-CYCLE"));
        let trav = project("traversal", &[]);
        let err = load(&trav, "cli do\n  use_dsl \"../evil.rb\"\nend\n", &clap_cfg()).unwrap_err();
        assert_eq!(err.diagnostics[0].code.as_deref(), Some("E-CLI-FRAGMENT-IO"));
        let bad = project("shared_bad", &[("shared.rb", "fragment dsl: :shared do\n  command :bad do\n  end\nend\n")]);
        let cfg = UnitFragmentConfig { eager_validate_shared: true, ..clap_cfg() };
        let err = load(&bad, "cli do\n  use_dsl \"shared.rb\"\nend\n", &cfg).unwrap_err();
        assert_eq!(err.diagnostics[0].code.as_deref(), Some("E-CLI-FRAGMENT"));
        assert!(err.to_string().contains("command"));
    }

    #[test]
    fn shared_stmt_allows_module_and_shared_calls_only() {
        let parsed = ParsedFile::parse("x.rbst", "module M\nend\nstruct :S do\nend\ncommand :C do\nend\n").unwrap();
        let program = parsed.result().node().as_program_node().unwrap();
        let stmts: Vec<_> = program.statements().body().iter().collect();
        assert!(is_shared_stmt_allowed(&stmts[0]));
        assert!(is_shared_stmt_allowed(&stmts[1]));
        assert!(!is_shared_stmt_allowed(&stmts[2]));
    }
}
