use r2r_compose::{AnalyzedLink, ContractType, PartArtifact, PartKind, PartSpec, Transport};
use r2r_core::emit_rust::{rewrite_crate_root_imports, rewrite_crate_to_self, strip_inner_crate_attrs};
use r2r_core::{CompileError, Domain, Profiler, ReflectionTable};
use std::collections::BTreeMap;
use std::path::Path;

/// GPUI desktop UI domain wrapper that discovers sibling compose.rbst or app.rbst links
/// and mounts sibling `dsl: :audio` parts for standalone GPUI builds.
#[derive(Debug, Default, Clone, Copy)]
pub(super) struct WorkspaceGpuiDomain;

struct SiblingWorkspace {
    links: Vec<r2r_gpui::ConnectedModule>,
    audio_parts: Vec<(String, String)>,
}

impl Domain for WorkspaceGpuiDomain {
    fn root_keyword(&self) -> &'static str {
        "ui"
    }

    fn domain(&self) -> &'static str {
        "gpu"
    }

    fn name(&self) -> &'static str {
        "r2r-gpui"
    }

    fn check(&self, path: &str, source: &str) -> Result<(), CompileError> {
        let ws = discover_sibling_workspace(path);
        r2r_gpui::compile_with_links(path, source, &ws.links).map(|_| ())
    }

    fn emit(&self, path: &str, source: &str) -> Result<BTreeMap<String, String>, CompileError> {
        let ws = discover_sibling_workspace(path);
        let ir = r2r_gpui::compile_with_links(path, source, &ws.links)?;
        let mut files = r2r_gpui::emit::files(&ir);
        mount_sibling_audio_parts(&mut files, &ws.audio_parts)?;
        Ok(files)
    }

    fn compile_check(
        &self,
        path: &str,
        source: &str,
        profiler: &mut Profiler,
    ) -> Result<ReflectionTable, CompileError> {
        let ws = discover_sibling_workspace(path);
        let ir = r2r_gpui::compile_with_links_profiled(path, source, &ws.links, profiler)?;
        let table = profiler.time("reflect", || r2r_gpui::build_reflection(&ir));
        Ok(table)
    }

    fn compile_emit(
        &self,
        path: &str,
        source: &str,
        profiler: &mut Profiler,
    ) -> Result<(ReflectionTable, BTreeMap<String, String>), CompileError> {
        let ws = discover_sibling_workspace(path);
        let ir = r2r_gpui::compile_with_links_profiled(path, source, &ws.links, profiler)?;
        let table = profiler.time("reflect", || r2r_gpui::build_reflection(&ir));
        let mut files = profiler.time("emit_code", || r2r_gpui::emit::files(&ir));
        mount_sibling_audio_parts(&mut files, &ws.audio_parts)?;
        Ok((table, files))
    }
}

fn contract_ty_to_connected(ty: ContractType) -> r2r_gpui::ConnectedTy {
    match ty {
        ContractType::String => r2r_gpui::ConnectedTy::String,
        ContractType::I32 => r2r_gpui::ConnectedTy::I32,
        ContractType::I64 => r2r_gpui::ConnectedTy::I64,
        ContractType::F64 => r2r_gpui::ConnectedTy::F64,
        ContractType::Bool => r2r_gpui::ConnectedTy::Bool,
        ContractType::StringList => r2r_gpui::ConnectedTy::StringList,
        ContractType::I64List => r2r_gpui::ConnectedTy::I64List,
        ContractType::F64List => r2r_gpui::ConnectedTy::F64List,
    }
}

pub(super) fn links_to_connected_modules(
    links: &[AnalyzedLink],
    parts: &[PartSpec],
) -> Vec<r2r_gpui::ConnectedModule> {
    let mut out = Vec::new();
    for link in links {
        match link.over {
            Transport::Mcp => {
                let client_mod = format!("{}_client", link.provider);
                let mut ops = BTreeMap::new();
                for op in &link.operations {
                    let params = op
                        .input
                        .iter()
                        .map(|f| r2r_gpui::ConnectedParam {
                            name: f.name.clone(),
                            ty: contract_ty_to_connected(f.ty),
                            optional: f.optional,
                        })
                        .collect();
                    ops.insert(
                        op.effective_name.clone(),
                        r2r_gpui::ConnectedOp {
                            name: op.effective_name.clone(),
                            operation: op.provider_op.clone(),
                            params,
                            client_mod: client_mod.clone(),
                        },
                    );
                }
                out.push(r2r_gpui::ConnectedModule {
                    provider: link.provider.clone(),
                    module_name: r2r_compose::to_pascal_case(&link.provider),
                    client_mod,
                    protocol: r2r_gpui::ConnectedProtocol::Mcp,
                    command: Vec::new(),
                    ops,
                });
            }
            Transport::Lsp => {
                let command = if !link.provider_command.is_empty() {
                    Some(&link.provider_command)
                } else {
                    parts
                        .iter()
                        .find(|p| p.name == link.provider)
                        .and_then(|p| match &p.kind {
                            PartKind::Program { command } => Some(command),
                            _ => None,
                        })
                };
                if let Some(command) = command {
                    out.push(r2r_gpui::ConnectedModule {
                        provider: link.provider.clone(),
                        module_name: r2r_compose::to_pascal_case(&link.provider),
                        client_mod: String::new(),
                        protocol: r2r_gpui::ConnectedProtocol::Lsp,
                        command: command.clone(),
                        ops: BTreeMap::new(),
                    });
                }
            }
            Transport::Direct => {}
        }
    }
    out
}

fn discover_sibling_workspace(path: &str) -> SiblingWorkspace {
    let target = Path::new(path);
    let parent = target
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));

    for candidate in ["compose.rbst", "app.rbst"] {
        let sibling = parent.join(candidate);
        if !sibling.is_file() {
            continue;
        }
        let Ok(compose_src) = std::fs::read_to_string(&sibling) else {
            continue;
        };
        let sibling_str = sibling.to_string_lossy().into_owned();
        let Ok((ir, analyzed)) = r2r_compose::compile(&sibling_str, &compose_src) else {
            continue;
        };
        if let Some(part) = find_matching_gpui_part(&ir.parts, target) {
            let matching_links: Vec<AnalyzedLink> = analyzed
                .links
                .iter()
                .filter(|l| l.consumer == part.name && matches!(l.over, Transport::Mcp | Transport::Lsp))
                .cloned()
                .collect();
            let audio_parts = ir
                .parts
                .iter()
                .filter_map(|p| match &p.kind {
                    PartKind::DomainFile { dsl, resolved_path, .. } if dsl == "audio" => {
                        Some((p.name.clone(), resolved_path.clone()))
                    }
                    _ => None,
                })
                .collect();
            return SiblingWorkspace {
                links: links_to_connected_modules(&matching_links, &ir.parts),
                audio_parts,
            };
        }
    }
    SiblingWorkspace {
        links: Vec::new(),
        audio_parts: Vec::new(),
    }
}

#[cfg(test)]
fn discover_sibling_links(path: &str) -> Vec<r2r_gpui::ConnectedModule> {
    discover_sibling_workspace(path).links
}

fn mount_sibling_audio_parts(
    files: &mut BTreeMap<String, String>,
    audio_parts: &[(String, String)],
) -> Result<(), CompileError> {
    for (part_name, resolved_path) in audio_parts {
        let Ok(audio_src) = std::fs::read_to_string(resolved_path) else {
            continue;
        };
        if audio_src.trim().is_empty() {
            continue;
        }
        let Some(res) = super::emit_native_part("audio", resolved_path, &audio_src) else {
            continue;
        };
        let emitted = res?;
        let primary_key = if emitted.contains_key("src/lib.rs") {
            "src/lib.rs"
        } else if emitted.contains_key("src/main.rs") {
            "src/main.rs"
        } else {
            continue;
        };

        let mut raw_extra: BTreeMap<String, String> = BTreeMap::new();
        for (rel, body) in &emitted {
            if rel == primary_key || (primary_key == "src/lib.rs" && rel == "src/main.rs") {
                continue;
            }
            if let Some(sub_rel) = rel.strip_prefix("src/") {
                raw_extra.insert(sub_rel.to_string(), body.clone());
            }
        }
        let local_mods = super::collect_local_mods(&raw_extra);
        let local_mod_refs: Vec<&str> = local_mods.iter().map(String::as_str).collect();

        let adapted = strip_inner_crate_attrs(&emitted[primary_key]);
        let module_rs = rewrite_crate_to_self(&adapted, &local_mod_refs);
        files.insert(format!("src/{part_name}.rs"), module_rs);

        for (sub_rel, body) in raw_extra {
            let cleaned = strip_inner_crate_attrs(&body);
            let rewritten = rewrite_crate_root_imports(&cleaned, &local_mod_refs);
            files.insert(format!("src/{part_name}/{sub_rel}"), rewritten);
        }

        if let Some(main_rs) = files.get_mut("src/main.rs") {
            let mod_decl = format!("mod {part_name};");
            if !main_rs.contains(&mod_decl) {
                if let Some(pos) = main_rs.find("\nmod ") {
                    main_rs.insert_str(pos + 1, &format!("{mod_decl}\n"));
                } else {
                    main_rs.insert_str(0, &format!("{mod_decl}\n"));
                }
            }
        }

        if let (Some(audio_toml), Some(gpui_toml)) =
            (emitted.get("Cargo.toml"), files.get_mut("Cargo.toml"))
        {
            let (deps, _) = super::parse_cargo_deps(audio_toml);
            for (dep_name, dep_spec) in deps {
                let prefix = format!("{dep_name} = ");
                if !gpui_toml.lines().any(|l| l.trim_start().starts_with(&prefix)) {
                    if !gpui_toml.ends_with('\n') {
                        gpui_toml.push('\n');
                    }
                    gpui_toml.push_str(&format!("{dep_name} = {dep_spec}\n"));
                }
            }
        }
    }
    Ok(())
}

fn find_matching_gpui_part<'a>(parts: &'a [PartSpec], target: &Path) -> Option<&'a PartSpec> {
    let canon_target = std::fs::canonicalize(target).ok();
    let target_fname = target.file_name();
    let target_stem = target.file_stem().and_then(|s| s.to_str());
    parts.iter().find(|p| {
        let PartKind::DomainFile { dsl, crate_name, resolved_path, .. } = &p.kind else {
            return false;
        };
        if dsl != "ui" || crate_name.as_deref().is_some_and(|c| c != "gpui") {
            return false;
        }
        if let (Some(ct), Ok(crp)) = (&canon_target, std::fs::canonicalize(resolved_path)) {
            if ct == &crp {
                return true;
            }
        }
        if target_fname.is_some() && Path::new(resolved_path).file_name() == target_fname {
            return true;
        }
        target_stem == Some(p.name.as_str())
    })
}

pub(super) fn compile_gpui_part(
    resolved_path: &str,
    source: &str,
    links: &[AnalyzedLink],
) -> Result<PartArtifact, CompileError> {
    let connected = links_to_connected_modules(links, &[]);
    let ir = r2r_gpui::compile_with_links(resolved_path, source, &connected)?;
    let pf = r2r_gpui::emit::part_files(&ir);
    Ok(PartArtifact {
        module_rs: pf.mod_rs,
        extra_files: pf.extra_files,
        deps: pf.deps,
        dev_deps: pf.dev_deps,
        assets: BTreeMap::new(),
        binary_assets: BTreeMap::new(),
        features: BTreeMap::new(),
        entry_fn: "run".to_string(),
        entry_from_fn: Some("run_from".to_string()),
        entry_async: false,
        main_thread: true,
        serves: false,
        serve_flag: None,
    })
}

#[cfg(test)]
#[path = "domains_gpui_tests.rs"]
mod tests;
