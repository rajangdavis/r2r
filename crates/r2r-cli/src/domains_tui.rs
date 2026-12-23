use r2r_compose::{AnalyzedLink, ContractType, PartArtifact, Transport};
use r2r_core::{CompileError, Domain, Profiler, ReflectionTable};
use std::collections::BTreeMap;
use std::path::Path;

/// Ratatui TUI domain wrapper that discovers sibling `compose.rbst` MCP connections for standalone checks.
#[derive(Debug, Default, Clone, Copy)]
pub(super) struct WorkspaceRatatuiDomain;

impl Domain for WorkspaceRatatuiDomain {
    fn root_keyword(&self) -> &'static str {
        "tui"
    }

    fn domain(&self) -> &'static str {
        "terminal"
    }

    fn name(&self) -> &'static str {
        "r2r-ratatui"
    }

    fn check(&self, path: &str, source: &str) -> Result<(), CompileError> {
        let connected = discover_sibling_connected(path);
        r2r_ratatui::compile_with_connected(path, source, &connected).map(|_| ())
    }

    fn emit(&self, path: &str, source: &str) -> Result<BTreeMap<String, String>, CompileError> {
        let connected = discover_sibling_connected(path);
        let ir = r2r_ratatui::compile_with_connected(path, source, &connected)?;
        Ok(r2r_ratatui::emit::files(&ir))
    }

    fn compile_check(
        &self,
        path: &str,
        source: &str,
        profiler: &mut Profiler,
    ) -> Result<ReflectionTable, CompileError> {
        let connected = discover_sibling_connected(path);
        let ir = r2r_ratatui::compile_with_connected_profiled(path, source, &connected, profiler)?;
        let table = profiler.time("reflect", || r2r_ratatui::build_reflection(&ir));
        Ok(table)
    }

    fn compile_emit(
        &self,
        path: &str,
        source: &str,
        profiler: &mut Profiler,
    ) -> Result<(ReflectionTable, BTreeMap<String, String>), CompileError> {
        let connected = discover_sibling_connected(path);
        let ir = r2r_ratatui::compile_with_connected_profiled(path, source, &connected, profiler)?;
        let table = profiler.time("reflect", || r2r_ratatui::build_reflection(&ir));
        let files = profiler.time("emit_code", || r2r_ratatui::emit::files(&ir));
        Ok((table, files))
    }
}

fn contract_ty_to_connected(ty: ContractType) -> r2r_ratatui::ConnectedTy {
    match ty {
        ContractType::String => r2r_ratatui::ConnectedTy::String,
        ContractType::I32 => r2r_ratatui::ConnectedTy::I32,
        ContractType::I64 => r2r_ratatui::ConnectedTy::I64,
        ContractType::F64 => r2r_ratatui::ConnectedTy::F64,
        ContractType::Bool => r2r_ratatui::ConnectedTy::Bool,
        ContractType::StringList => r2r_ratatui::ConnectedTy::StringList,
        ContractType::I64List => r2r_ratatui::ConnectedTy::I64List,
        ContractType::F64List => r2r_ratatui::ConnectedTy::F64List,
    }
}

pub(super) fn links_to_connected_modules(
    links: &[AnalyzedLink],
) -> Vec<r2r_ratatui::ConnectedModule> {
    let mut out = Vec::new();
    for link in links {
        if link.over != Transport::Mcp {
            continue;
        }
        let client_mod = format!("{}_client", link.provider);
        let mut ops = BTreeMap::new();
        for op in &link.operations {
            let params = op
                .input
                .iter()
                .map(|f| r2r_ratatui::ConnectedParam {
                    name: f.name.clone(),
                    ty: contract_ty_to_connected(f.ty),
                    optional: f.optional,
                })
                .collect();
            ops.insert(
                op.effective_name.clone(),
                r2r_ratatui::ConnectedOp {
                    name: op.effective_name.clone(),
                    operation: op.provider_op.clone(),
                    params,
                    client_mod: client_mod.clone(),
                },
            );
        }
        out.push(r2r_ratatui::ConnectedModule {
            provider: link.provider.clone(),
            module_name: r2r_compose::to_pascal_case(&link.provider),
            client_mod,
            ops,
            has_events: link.events_route.is_some(),
        });
    }
    out
}

fn discover_sibling_connected(path: &str) -> Vec<r2r_ratatui::ConnectedModule> {
    let target = Path::new(path);
    let parent = target
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let sibling = parent.join("compose.rbst");
    if !sibling.is_file() {
        return Vec::new();
    }
    let Ok(compose_src) = std::fs::read_to_string(&sibling) else {
        return Vec::new();
    };
    let sibling_str = sibling.to_string_lossy().into_owned();
    let Ok((ir, analyzed)) = r2r_compose::compile(&sibling_str, &compose_src) else {
        return Vec::new();
    };
    let canon_target = std::fs::canonicalize(target).ok();
    let target_fname = target.file_name();
    let target_stem = target.file_stem().and_then(|s| s.to_str());
    let matched_part = ir.parts.iter().find(|p| {
        if p.dsl() != Some("tui") {
            return false;
        }
        if let Some(rp) = p.resolved_path() {
            if let (Some(ct), Ok(crp)) = (&canon_target, std::fs::canonicalize(rp)) {
                if ct == &crp {
                    return true;
                }
            }
            if target_fname.is_some() && Path::new(rp).file_name() == target_fname {
                return true;
            }
        }
        target_stem == Some(p.name.as_str())
    });
    let Some(part) = matched_part else {
        return Vec::new();
    };
    let mcp_links: Vec<AnalyzedLink> = analyzed
        .links
        .iter()
        .filter(|l| l.consumer == part.name && l.over == Transport::Mcp)
        .cloned()
        .collect();
    links_to_connected_modules(&mcp_links)
}

pub(super) fn compile_tui_part(
    resolved_path: &str,
    source: &str,
    links: &[AnalyzedLink],
) -> Result<PartArtifact, CompileError> {
    let connected = links_to_connected_modules(links);
    let ir = r2r_ratatui::compile_with_connected(resolved_path, source, &connected)?;
    let pf = r2r_ratatui::part_files(&ir);
    Ok(PartArtifact {
        module_rs: pf.mod_rs,
        extra_files: pf.extra_files,
        deps: pf.deps,
        dev_deps: pf.dev_deps,
        assets: BTreeMap::new(),
        binary_assets: BTreeMap::new(),
        features: BTreeMap::new(),
        entry_fn: "run".to_string(),
        entry_from_fn: None,
        entry_async: false,
        main_thread: false,
        serves: false,
        serve_flag: None,
    })
}
