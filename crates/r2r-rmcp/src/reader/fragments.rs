use crate::reader::decl::bad_suggest;
use r2r_core::diagnostic::{CompileError, Diagnostic};
use r2r_core::fragments::unit::{
    load_units as core_load_units, parse_unit_embed_file, validate_shared_block_stmts,
    UnitFragmentConfig, UnitFragmentKind, UnitSource,
};
use r2r_core::prism_util::{self, DslCall, ParsedFile};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

pub use r2r_core::fragments::unit::SHARED_FRAGMENT_DECLS;
pub use r2r_core::fragments::{resolve_contained_file, resolve_project_root, validate_rel_path};

/// One source file participating in an MCP compilation unit (the main spec or a fragment).
#[derive(Debug, Clone)]
pub struct SourceUnit {
    pub path: String,
    pub source: String,
    pub is_fragment: bool,
    pub is_shared: bool,
}

/// Ordered source units plus a child-index map keyed by unit and use_dsl path.
pub struct LoadedUnits {
    pub units: Vec<SourceUnit>,
    pub fragment_links: BTreeMap<(usize, String), usize>,
}

fn unit_cfg() -> UnitFragmentConfig<'static> {
    UnitFragmentConfig {
        root_keyword: "mcp",
        allowed_fragment_dsls: &["mcp", "auth", "shared"],
        top_level_root_wrappers: &["auth", "pack"],
        recurse_use_dsl_blocks: &["pack"],
        err_code: "E-RMCP-FRAGMENT",
        cycle_code: "E-RMCP-FRAGMENT-CYCLE",
        path_code: "E-RMCP-FRAGMENT-IO",
        label: "MCP",
        allow_unit_dir_fallback: false,
        dedup_use_dsls: false,
        eager_validate_shared: false,
    }
}

/// Load the main spec and recursively expand all `use_dsl "path"` fragments into `LoadedUnits`.
pub fn load_units(
    app_root: Option<&Path>,
    main_path: &str,
    main_source: &str,
    use_dsls: &mut Vec<String>,
) -> Result<LoadedUnits, CompileError> {
    let core_units = match core_load_units(main_path, main_source, &unit_cfg()) {
        Ok(units) => units,
        Err(mut err) => {
            for diag in &mut err.diagnostics {
                if diag.code.as_deref() == Some("E-RMCP-FRAGMENT")
                    && diag.message.contains("cannot include non-shared fragment")
                {
                    diag.code = Some("E-RMCP-SHARED-FRAGMENT".to_string());
                }
            }
            return Err(err);
        }
    };
    let mut units = Vec::with_capacity(core_units.len());
    for u in &core_units {
        let is_shared = u.kind == UnitFragmentKind::Shared;
        if is_shared {
            validate_shared_unit(u)?;
        }
        units.push(SourceUnit {
            path: u.path.clone(),
            source: u.source.clone(),
            is_fragment: u.kind != UnitFragmentKind::Root,
            is_shared,
        });
    }
    for u in &core_units {
        use_dsls.extend(u.use_dsls.iter().cloned());
    }
    let fragment_links = build_fragment_links(app_root, &core_units)?;
    Ok(LoadedUnits { units, fragment_links })
}

fn validate_shared_unit(u: &UnitSource) -> Result<(), CompileError> {
    let parsed = ParsedFile::parse(&u.path, &u.source)?;
    let top = parsed.top_level_calls()?;
    let Some(root) = top.first() else {
        return Ok(());
    };
    let Some(block) = root.block.as_ref() else {
        return Ok(());
    };
    validate_shared_block_stmts(&u.path, &u.source, block, "E-RMCP-SHARED-FRAGMENT")
}

fn build_fragment_links(
    app_root: Option<&Path>,
    units: &[UnitSource],
) -> Result<BTreeMap<(usize, String), usize>, CompileError> {
    let mut links = BTreeMap::new();
    let Some(root) = app_root else {
        return Ok(links);
    };
    let index: BTreeMap<String, usize> = units
        .iter()
        .enumerate()
        .map(|(i, u)| (u.path.clone(), i))
        .collect();
    for (i, unit) in units.iter().enumerate() {
        for rel in &unit.use_dsls {
            let (full, _) = resolve_contained_file(
                root,
                &unit.path,
                rel,
                "E-RMCP-FRAGMENT-IO",
                "`use_dsl`",
            )?;
            let full = full.to_string_lossy().into_owned();
            if let Some(&child) = index.get(&full) {
                links.insert((i, rel.clone()), child);
            }
        }
    }
    Ok(links)
}

/// Parse an `embed_file "path", as: :sym` entry, reject duplicates, and load contents relative to its unit directory.
pub fn parse_embed_file_entry(
    u_path: &str,
    u_src: &str,
    index: &r2r_core::diagnostic::LineIndex,
    child: &DslCall<'_>,
    app_root: Option<&Path>,
    seen_embeds: &mut BTreeSet<String>,
    embedded_files: &mut Vec<r2r_core::EmbeddedFileSpec>,
) -> Result<(), CompileError> {
    let virtual_skip = resolve_project_root(u_path).is_none();
    let spec = parse_unit_embed_file(
        u_path,
        u_src,
        index,
        child,
        app_root,
        embedded_files,
        "E-DUP-EMBED",
        virtual_skip,
    )?;
    seen_embeds.insert(spec.as_name.clone());
    embedded_files.push(spec);
    Ok(())
}

pub struct DeclEntry<'a> {
    pub unit_idx: usize,
    pub raw: ruby_prism::CallNode<'a>,
    pub dsl: DslCall<'a>,
    pub pack: Option<String>,
}

/// A Ruby `module Name ... end` declaration discovered while flattening a unit.
pub struct ModuleEntry<'a> {
    pub unit_idx: usize,
    pub node: ruby_prism::ModuleNode<'a>,
}

pub fn flatten_unit_decls<'a>(
    unit_idx: usize,
    parsed_units: &'a [ParsedFile<'a>],
    links: &BTreeMap<(usize, String), usize>,
    known_decls: &[&str],
    modules_out: &mut Vec<ModuleEntry<'a>>,
    out: &mut Vec<DeclEntry<'a>>,
) -> Result<(), CompileError> {
    flatten_unit_decls_scoped(unit_idx, parsed_units, links, known_decls, None, modules_out, out)
}

#[allow(clippy::too_many_arguments)]
fn flatten_unit_decls_scoped<'a>(
    unit_idx: usize,
    parsed_units: &'a [ParsedFile<'a>],
    links: &BTreeMap<(usize, String), usize>,
    known_decls: &[&str],
    inherited_pack: Option<&str>,
    modules_out: &mut Vec<ModuleEntry<'a>>,
    out: &mut Vec<DeclEntry<'a>>,
) -> Result<(), CompileError> {
    let parsed = &parsed_units[unit_idx];
    let top = parsed.top_level_calls()?;
    let Some(root) = top.first() else {
        return Ok(());
    };
    let path_pack = r2r_core::packs::infer_pack_from_path(&parsed.path);
    let effective_pack = path_pack.as_deref().or(inherited_pack);
    if root.name == "auth" {
        if let Some(program) = parsed.result().node().as_program_node() {
            if let Some(raw) = program.statements().body().iter().next().and_then(|n| n.as_call_node()) {
                let dsl = DslCall::from_call(&raw, &parsed.index, &parsed.path, parsed.source)?;
                out.push(DeclEntry { unit_idx, raw, dsl, pack: None });
            }
        }
        return Ok(());
    }
    if root.name == "pack" {
        if let Some(program) = parsed.result().node().as_program_node() {
            if let Some(raw) = program.statements().body().iter().next().and_then(|n| n.as_call_node()) {
                let dsl = DslCall::from_call(&raw, &parsed.index, &parsed.path, parsed.source)?;
                let pack_name = dsl.pos.first().and_then(prism_util::as_symbol_or_string);
                if let Some(ref pblock) = dsl.block {
                    flatten_block_calls(unit_idx, pblock, parsed_units, links, known_decls, pack_name.as_deref(), true, modules_out, out)?;
                }
                out.push(DeclEntry { unit_idx, raw, dsl, pack: None });
            }
        }
        return Ok(());
    }
    let Some(ref root_block) = root.block else {
        return Ok(());
    };
    flatten_block_calls(unit_idx, root_block, parsed_units, links, known_decls, effective_pack, false, modules_out, out)
}

#[allow(clippy::too_many_arguments)]
fn flatten_block_calls<'a>(
    unit_idx: usize,
    block: &ruby_prism::BlockNode<'a>,
    parsed_units: &'a [ParsedFile<'a>],
    links: &BTreeMap<(usize, String), usize>,
    known_decls: &[&str],
    scope_pack: Option<&str>,
    inside_pack: bool,
    modules_out: &mut Vec<ModuleEntry<'a>>,
    out: &mut Vec<DeclEntry<'a>>,
) -> Result<(), CompileError> {
    let parsed = &parsed_units[unit_idx];
    let Some(body) = block.body() else {
        return Ok(());
    };
    let Some(stmts) = body.as_statements_node() else {
        let span = prism_util::node_token_span(&parsed.index, parsed.source, &body.location());
        return Err(CompileError::from_diagnostic(Diagnostic::at(
            &parsed.path,
            span,
            "E-SYNTAX",
            "expected a list of DSL calls inside `mcp` block",
        )));
    };
    for node in stmts.body().iter() {
        if let Some(module_node) = node.as_module_node() {
            modules_out.push(ModuleEntry { unit_idx, node: module_node });
            continue;
        }
        let Some(raw) = node.as_call_node() else {
            let span = prism_util::node_token_span(&parsed.index, parsed.source, &node.location());
            return Err(CompileError::from_diagnostic(Diagnostic::at(
                &parsed.path,
                span,
                "E-SYNTAX",
                "expected a DSL call statement",
            )));
        };
        let dsl = DslCall::from_call(&raw, &parsed.index, &parsed.path, parsed.source)?;
        if inside_pack && crate::reader::packs::is_pack_directive(&dsl.name) {
            continue;
        }
        if !known_decls.contains(&dsl.name.as_str()) {
            return Err(bad_suggest(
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
                crate::reader::decl::bad_loc(&parsed.path, parsed.source, &dsl.loc, "E-SYNTAX", "`use_dsl` requires a path string")
            })?;
            if let Some(&child_idx) = links.get(&(unit_idx, rel)) {
                flatten_unit_decls_scoped(child_idx, parsed_units, links, known_decls, scope_pack, modules_out, out)?;
            }
            continue;
        }
        if dsl.name == "pack" {
            let pack_name = dsl.pos.first().and_then(prism_util::as_symbol_or_string);
            if let Some(ref pblock) = dsl.block {
                flatten_block_calls(unit_idx, pblock, parsed_units, links, known_decls, pack_name.as_deref(), true, modules_out, out)?;
            }
            out.push(DeclEntry { unit_idx, raw, dsl, pack: None });
            continue;
        }
        out.push(DeclEntry { unit_idx, raw, dsl, pack: scope_pack.map(str::to_string) });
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
