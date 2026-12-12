//! Multi-file `use_dsl "rel/path.rbst"` fragment loader and `embed_file` resolver for `r2r-clap`.

use r2r_core::diagnostic::{CompileError, Diagnostic, LineIndex};
use r2r_core::fragments::unit::{
    load_units as core_load_units, parse_unit_embed_file, UnitFragmentConfig, UnitFragmentKind,
};
use r2r_core::fragments::{parent_dir, resolve_project_root, validate_rel_path};
use r2r_core::prism_util::{self, loc_byte_range, DslCall, ParsedFile};
use r2r_core::EmbeddedFileSpec;
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

pub use r2r_core::fragments::unit::SHARED_FRAGMENT_DECLS;

/// Kind of compilation unit participating in a CLI spec.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FragmentKind {
    Root,
    Cli,
    Shared,
}

/// One source file participating in a CLI compilation unit (main spec or `use_dsl` fragment).
#[derive(Debug, Clone)]
pub struct SourceUnit {
    pub path: String,
    pub source: String,
    pub kind: FragmentKind,
}

/// Ordered source units plus a map from `(unit_idx, use_dsl_rel_path)` to child unit index.
pub struct LoadedUnits {
    pub units: Vec<SourceUnit>,
    pub fragment_links: BTreeMap<(usize, String), usize>,
}

/// Flattened declaration statement paired with its originating unit index.
pub struct DeclEntry<'a> {
    pub unit_idx: usize,
    pub raw: ruby_prism::CallNode<'a>,
    pub dsl: DslCall<'a>,
}

fn bad_loc(
    path: &str,
    source: &str,
    loc: &ruby_prism::Location<'_>,
    code: &str,
    msg: impl Into<String>,
) -> CompileError {
    let (s, e) = loc_byte_range(source, loc);
    Diagnostic::bad(path, source, s, e, code, msg, None, std::iter::empty::<&str>())
}

fn clap_cfg() -> UnitFragmentConfig<'static> {
    UnitFragmentConfig {
        root_keyword: "cli",
        allowed_fragment_dsls: &["cli", "shared"],
        top_level_root_wrappers: &["cli"],
        recurse_use_dsl_blocks: &[],
        err_code: "E-CLI-FRAGMENT",
        cycle_code: "E-CLI-FRAGMENT-CYCLE",
        path_code: "E-CLI-FRAGMENT-IO",
        label: "CLI",
        allow_unit_dir_fallback: true,
        dedup_use_dsls: true,
        eager_validate_shared: false,
    }
}

fn fragment_kind(kind: UnitFragmentKind) -> FragmentKind {
    match kind {
        UnitFragmentKind::Root => FragmentKind::Root,
        UnitFragmentKind::Domain => FragmentKind::Cli,
        UnitFragmentKind::Shared => FragmentKind::Shared,
    }
}

fn child_unit_index(
    app_root: Option<&Path>,
    unit_path: &str,
    rel: &str,
    units: &[SourceUnit],
) -> Option<usize> {
    let root = app_root?;
    let unit_dir = resolve_project_root(unit_path).unwrap_or_else(|| parent_dir(unit_path));
    let rel_buf = validate_rel_path(unit_path, rel, "E-CLI-FRAGMENT-IO", "`use_dsl`").ok()?;
    let local = unit_dir.join(&rel_buf);
    let candidate = if unit_dir != root && local.is_file() {
        local
    } else {
        root.join(&rel_buf)
    };
    let canon = std::fs::canonicalize(&candidate).ok();
    units.iter().position(|u| {
        Path::new(&u.path) == candidate.as_path()
            || (canon.is_some() && std::fs::canonicalize(&u.path).ok() == canon)
    })
}

/// Load the main CLI spec and recursively expand all `use_dsl "path"` fragments.
pub fn load_units(
    app_root: Option<&Path>,
    main_path: &str,
    main_source: &str,
    use_dsls: &mut Vec<String>,
) -> Result<LoadedUnits, CompileError> {
    let core_units = core_load_units(main_path, main_source, &clap_cfg())?;
    let units: Vec<SourceUnit> = core_units
        .iter()
        .map(|u| SourceUnit {
            path: u.path.clone(),
            source: u.source.clone(),
            kind: fragment_kind(u.kind),
        })
        .collect();
    let root = app_root
        .map(Path::to_path_buf)
        .or_else(|| resolve_project_root(main_path));
    let mut fragment_links = BTreeMap::new();
    for (idx, u) in core_units.iter().enumerate() {
        for rel in &u.use_dsls {
            if !use_dsls.contains(rel) {
                use_dsls.push(rel.clone());
            }
            if let Some(child) =
                child_unit_index(root.as_deref(), units[idx].path.as_str(), rel, &units)
            {
                fragment_links.insert((idx, rel.clone()), child);
            }
        }
    }
    Ok(LoadedUnits {
        units,
        fragment_links,
    })
}

/// Flatten all declarations across the root `cli` unit and recursively included fragments.
pub fn flatten_unit_decls<'a>(
    unit_idx: usize,
    loaded: &LoadedUnits,
    parsed_units: &'a [ParsedFile<'a>],
    out: &mut Vec<DeclEntry<'a>>,
    modules_out: &mut Vec<(usize, ruby_prism::ModuleNode<'a>)>,
) -> Result<(), CompileError> {
    let mut visited = BTreeSet::new();
    flatten_unit_decls_rec(
        unit_idx,
        loaded,
        parsed_units,
        &mut visited,
        out,
        modules_out,
    )
}

fn flatten_unit_decls_rec<'a>(
    unit_idx: usize,
    loaded: &LoadedUnits,
    parsed_units: &'a [ParsedFile<'a>],
    visited: &mut BTreeSet<usize>,
    out: &mut Vec<DeclEntry<'a>>,
    modules_out: &mut Vec<(usize, ruby_prism::ModuleNode<'a>)>,
) -> Result<(), CompileError> {
    if !visited.insert(unit_idx) {
        return Ok(());
    }
    let parsed = &parsed_units[unit_idx];
    let kind = loaded.units[unit_idx].kind;
    let top = parsed.top_level_calls()?;
    let Some(root) = top.first() else {
        return Ok(());
    };
    let Some(ref block) = root.block else {
        return Ok(());
    };
    let children = crate::lang2::unit_children_with_raw(
        block,
        &parsed.index,
        &parsed.path,
        parsed.source,
    )?;
    for module in children.modules {
        modules_out.push((unit_idx, module));
    }
    for (raw, dsl) in children.calls {
        if kind == FragmentKind::Shared && !SHARED_FRAGMENT_DECLS.contains(&dsl.name.as_str()) {
            return Err(bad_loc(
                &parsed.path,
                parsed.source,
                &dsl.loc,
                "E-CLI-FRAGMENT",
                format!(
                    "declaration `{}` is not allowed inside `fragment dsl: :shared` (allowed: {})",
                    dsl.name,
                    SHARED_FRAGMENT_DECLS.join(", ")
                ),
            ));
        }
        if dsl.name == "use_dsl" {
            let rel = dsl.pos.first().and_then(prism_util::as_string).ok_or_else(|| {
                bad_loc(
                    &parsed.path,
                    parsed.source,
                    &dsl.loc,
                    "E-CLI-FRAGMENT",
                    "`use_dsl` requires a relative path string",
                )
            })?;
            if let Some(&child_idx) = loaded.fragment_links.get(&(unit_idx, rel)) {
                flatten_unit_decls_rec(
                    child_idx,
                    loaded,
                    parsed_units,
                    visited,
                    out,
                    modules_out,
                )?;
            }
            continue;
        }
        out.push(DeclEntry { unit_idx, raw, dsl });
    }
    Ok(())
}

/// Parse and load one `embed_file "rel/path", as: :sym` relative to its declaring unit directory.
pub fn load_unit_embed_file(
    unit_path: &str,
    unit_source: &str,
    index: &LineIndex,
    call: &DslCall<'_>,
    app_root: Option<&Path>,
    existing: &[EmbeddedFileSpec],
) -> Result<EmbeddedFileSpec, CompileError> {
    parse_unit_embed_file(
        unit_path,
        unit_source,
        index,
        call,
        app_root,
        existing,
        "E-EMBED",
        false,
    )
}
