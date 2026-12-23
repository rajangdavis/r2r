use crate::analyzer::{AnalyzedCompose, AnalyzedLink, AnalyzedOp};
use crate::boundary::render_boundary_lock;
use crate::emit_direct::{emit_direct_module, rust_ret_type};
use crate::emit_main::emit_main_rs;
use crate::emit_mcp::{emit_mcp_client_stub, emit_synthesized_mcp_cli};
use crate::ir::{ComposeIr, PartArtifact, PartKind, PartProvider, PartSpec, Transport};
use crate::reader_shapes::diag_at_line;
use r2r_core::fs_util::validate_rel_path;
use r2r_core::reflect::{
    ConstraintSummary, Effect, ReflectEntrypoint, ReflectField, ReflectType, ReflectionTable,
    REFLECTION_SCHEMA_VERSION,
};
use r2r_core::CompileError;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

const RESERVED_ROOT_FILES: &[&str] = &["Cargo.toml", "rust-toolchain.toml", "boundary.lock"];

#[derive(Debug, Clone, PartialEq, Eq)]
struct ParsedDep {
    version: Option<String>,
    default_features: Option<bool>,
    optional: Option<bool>,
    path: Option<String>,
    git: Option<String>,
    package: Option<String>,
    features: BTreeSet<String>,
}

fn parse_dep_spec(raw: &str) -> ParsedDep {
    let s = raw.trim();
    if let Some(inner) = s.strip_prefix('"').and_then(|r| r.strip_suffix('"')) {
        return ParsedDep {
            version: Some(inner.to_string()),
            default_features: None,
            optional: None,
            path: None,
            git: None,
            package: None,
            features: BTreeSet::new(),
        };
    }
    let mut dep = ParsedDep {
        version: None,
        default_features: None,
        optional: None,
        path: None,
        git: None,
        package: None,
        features: BTreeSet::new(),
    };
    let body = s.strip_prefix('{').and_then(|r| r.strip_suffix('}')).unwrap_or(s);
    for entry in split_toml_fields(body) {
        let Some((k, v)) = entry.split_once('=') else { continue };
        let (k, v) = (k.trim(), v.trim());
        match k {
            "version" => dep.version = unquote(v),
            "default-features" => dep.default_features = v.parse::<bool>().ok(),
            "optional" => dep.optional = v.parse::<bool>().ok(),
            "path" => dep.path = unquote(v),
            "git" => dep.git = unquote(v),
            "package" => dep.package = unquote(v),
            "features" => {
                if let Some(arr) = v.strip_prefix('[').and_then(|r| r.strip_suffix(']')) {
                    for item in arr.split(',') {
                        if let Some(f) = unquote(item.trim()) {
                            dep.features.insert(f);
                        }
                    }
                }
            }
            _ => {}
        }
    }
    dep
}

fn split_toml_fields(s: &str) -> Vec<&str> {
    let (mut out, mut start, mut depth, mut in_str) = (Vec::new(), 0usize, 0usize, false);
    let bytes = s.as_bytes();
    for (i, &b) in bytes.iter().enumerate() {
        match b {
            b'"' => in_str = !in_str,
            b'[' | b'{' if !in_str => depth += 1,
            b']' | b'}' if !in_str => depth = depth.saturating_sub(1),
            b',' if !in_str && depth == 0 => {
                out.push(s[start..i].trim());
                start = i + 1;
            }
            _ => {}
        }
    }
    if start < s.len() {
        out.push(s[start..].trim());
    }
    out
}

fn unquote(s: &str) -> Option<String> {
    s.strip_prefix('"').and_then(|r| r.strip_suffix('"')).map(str::to_string)
}

fn render_dep_spec(dep: &ParsedDep) -> String {
    if dep.features.is_empty() && dep.default_features.is_none() && dep.optional.is_none() && dep.path.is_none() && dep.git.is_none() && dep.package.is_none() {
        if let Some(ref v) = dep.version {
            return format!("\"{v}\"");
        }
    }
    let mut parts = Vec::new();
    if let Some(ref v) = dep.version { parts.push(format!("version = \"{v}\"")); }
    if let Some(ref p) = dep.path { parts.push(format!("path = \"{p}\"")); }
    if let Some(ref g) = dep.git { parts.push(format!("git = \"{g}\"")); }
    if let Some(ref pkg) = dep.package { parts.push(format!("package = \"{pkg}\"")); }
    if let Some(df) = dep.default_features { parts.push(format!("default-features = {df}")); }
    if let Some(opt) = dep.optional { parts.push(format!("optional = {opt}")); }
    if !dep.features.is_empty() {
        let feats: Vec<String> = dep.features.iter().map(|f| format!("\"{f}\"")).collect();
        parts.push(format!("features = [{}]", feats.join(", ")));
    }
    format!("{{ {} }}", parts.join(", "))
}

fn merge_dep(
    path: &str,
    line: usize,
    map: &mut BTreeMap<String, ParsedDep>,
    crate_name: &str,
    spec_raw: &str,
) -> Result<(), CompileError> {
    let incoming = parse_dep_spec(spec_raw);
    if let Some(existing) = map.get_mut(crate_name) {
        if existing.version != incoming.version
            || existing.default_features != incoming.default_features
            || existing.optional != incoming.optional
            || existing.path != incoming.path
            || existing.git != incoming.git
            || existing.package != incoming.package
        {
            return Err(diag_at_line(
                path,
                line,
                "E-COMPOSE-CRATE-CONFLICT",
                format!(
                    "conflicting Cargo dependency specs for crate '{crate_name}': '{}' vs '{}'",
                    render_dep_spec(existing),
                    render_dep_spec(&incoming)
                ),
            ));
        }
        existing.features.extend(incoming.features);
    } else {
        map.insert(crate_name.to_string(), incoming);
    }
    Ok(())
}

fn is_client_only_mcp_provider(part: &PartSpec, analyzed: &AnalyzedCompose) -> bool {
    part.dsl() == Some("mcp")
        && analyzed.links.iter().any(|l| l.over == Transport::Mcp && l.provider == part.name)
        && !analyzed.serve_parts.contains(&part.name)
        && analyzed.entry_part.as_deref() != Some(part.name.as_str())
        && !analyzed.links.iter().any(|l| l.over == Transport::Direct && l.provider == part.name)
}

fn check_asset_path(compose_path: &str, line: usize, rel: &str, allow_src: bool) -> Result<(), CompileError> {
    validate_rel_path(rel).map_err(|msg| diag_at_line(compose_path, line, "E-COMPOSE-ASSET-CLASH", msg))?;
    if RESERVED_ROOT_FILES.contains(&rel) || (!allow_src && (rel == "src" || rel.starts_with("src/"))) {
        return Err(diag_at_line(compose_path, line, "E-COMPOSE-ASSET-CLASH", format!("part asset path '{rel}' collides with reserved crate path")));
    }
    Ok(())
}

/// Emit all files for a composed Rust binary crate.
pub fn emit_crate(ir: &ComposeIr, analyzed: &AnalyzedCompose, provider: &dyn PartProvider) -> Result<BTreeMap<String, String>, CompileError> {
    emit_crate_with_binaries(ir, analyzed, provider).map(|(f, _)| f)
}
/// Emit all text and binary files for a composed Rust binary crate.
pub fn emit_crate_with_binaries(ir: &ComposeIr, analyzed: &AnalyzedCompose, provider: &dyn PartProvider) -> Result<(BTreeMap<String, String>, BTreeMap<String, Vec<u8>>), CompileError> {
    let mut files: BTreeMap<String, String> = BTreeMap::new();
    let mut binaries: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    let mut artifacts: BTreeMap<String, PartArtifact> = BTreeMap::new();
    let mut deps: BTreeMap<String, ParsedDep> = BTreeMap::new();
    let mut dev_deps: BTreeMap<String, ParsedDep> = BTreeMap::new();
    let mut features: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut workspace_members: BTreeSet<String> = BTreeSet::new();
    let mut part_dep_keys: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut global_dep_keys: BTreeSet<String> = BTreeSet::new();
    crate::check_pure_dsl_parts(ir, analyzed, provider)?;

    // Direct / MCP links may require serde/serde_json.
    let has_direct = analyzed.links.iter().any(|l| l.over == Transport::Direct);
    let has_mcp = analyzed.links.iter().any(|l| l.over == Transport::Mcp);
    if has_direct || has_mcp {
        merge_dep(&ir.path, ir.line, &mut deps, "serde", r#"{ version = "1", features = ["derive"] }"#)?;
        merge_dep(&ir.path, ir.line, &mut deps, "serde_json", r#""1""#)?;
        global_dep_keys.insert("serde".to_string());
        global_dep_keys.insert("serde_json".to_string());
    }

    // Compile MCP client modules first so deps and real/stub dispatch are known for synthesized CLIs.
    let mut mcp_by_prov: BTreeMap<&str, Vec<&AnalyzedLink>> = BTreeMap::new();
    for link in &analyzed.links {
        if link.over == Transport::Mcp {
            mcp_by_prov.entry(link.provider.as_str()).or_default().push(link);
        }
    }
    let mut mcp_clients: BTreeMap<String, String> = BTreeMap::new();
    let mut real_mcp_providers: BTreeSet<String> = BTreeSet::new();
    for (prov, links) in mcp_by_prov {
        let client_src = if let Some(ppart) = ir.part(prov) {
            if let PartKind::DomainFile { resolved_path, .. } = &ppart.kind {
                let src = analyzed.parts.get(prov).and_then(|p| p.source.as_deref()).unwrap_or("");
                match provider.compile_mcp_client(ppart, resolved_path, src, &ir.name)? {
                    Some(client_art) => {
                        for (k, v) in &client_art.deps {
                            merge_dep(&ir.path, ppart.line, &mut deps, k, v)?;
                        }
                        real_mcp_providers.insert(prov.to_string());
                        client_art.source
                    }
                    None => emit_mcp_client_stub(prov, &links),
                }
            } else {
                emit_mcp_client_stub(prov, &links)
            }
        } else {
            emit_mcp_client_stub(prov, &links)
        };
        mcp_clients.insert(format!("src/{prov}/client.rs"), client_src);
    }

    for part in &ir.parts {
        let PartKind::DomainFile { resolved_path, .. } = &part.kind else { continue };
        if is_client_only_mcp_provider(part, analyzed) {
            continue;
        }
        let part_info = analyzed.parts.get(&part.name);
        let art = if part_info.is_some_and(|p| p.synthesized) {
            emit_synthesized_mcp_cli(ir, &part.name, analyzed, &real_mcp_providers)?
        } else {
            let src = part_info.and_then(|p| p.source.as_deref()).unwrap_or("");
            let consumer_links: Vec<AnalyzedLink> = analyzed
                .links
                .iter()
                .filter(|l| {
                    l.consumer == part.name
                        && matches!(l.over, Transport::Mcp | Transport::Lsp | Transport::Direct)
                })
                .cloned()
                .collect();
            match provider.compile_part_with_links(part, resolved_path, src, &consumer_links)? {
                Some(a) => a,
                None => build_stub_artifact(ir, &part.name, part.dsl(), analyzed),
            }
        };
        for (k, v) in &art.deps {
            merge_dep(&ir.path, part.line, &mut deps, k, v)?;
        }
        for (k, v) in &art.dev_deps {
            merge_dep(&ir.path, part.line, &mut dev_deps, k, v)?;
        }
        part_dep_keys.entry(part.name.clone()).or_default().extend(art.deps.keys().cloned());
        for (fname, targets) in &art.features {
            features.entry(fname.clone()).or_default().extend(targets.iter().cloned());
        }
        for (rel, body) in &art.extra_files {
            check_asset_path(&ir.path, part.line, rel, true)?;
            let mounted = format!("src/{}/{rel}", part.name);
            if files.insert(mounted.clone(), body.clone()).is_some() {
                return Err(diag_at_line(&ir.path, part.line, "E-COMPOSE-ASSET-CLASH", format!("duplicate emitted file '{mounted}'")));
            }
        }
        for (rel, body) in &art.assets {
            check_asset_path(&ir.path, part.line, rel, false)?;
            if let Some(dir) = rel.strip_suffix("/Cargo.toml") { workspace_members.insert(dir.to_string()); }
            if files.insert(rel.clone(), body.clone()).is_some() { return Err(diag_at_line(&ir.path, part.line, "E-COMPOSE-ASSET-CLASH", format!("duplicate asset path '{rel}' across composed parts"))); }
        }
        for (rel, bytes) in &art.binary_assets {
            check_asset_path(&ir.path, part.line, rel, false)?;
            if binaries.insert(rel.clone(), bytes.clone()).is_some() { return Err(diag_at_line(&ir.path, part.line, "E-COMPOSE-ASSET-CLASH", format!("duplicate binary asset path '{rel}' across composed parts"))); }
        }
        let part_mod = format!("src/{}.rs", part.name);
        if files.insert(part_mod.clone(), art.module_rs.clone()).is_some() {
            return Err(diag_at_line(&ir.path, part.line, "E-COMPOSE-ASSET-CLASH", format!("duplicate emitted file '{part_mod}'")));
        }
        artifacts.insert(part.name.clone(), art);
    }

    // Add tokio if any part is async.
    if artifacts.values().any(|a| a.entry_async) {
        merge_dep(&ir.path, ir.line, &mut deps, "tokio", r#"{ version = "1", features = ["rt-multi-thread", "macros"] }"#)?;
        global_dep_keys.insert("tokio".to_string());
    }

    apply_optional_part_features(ir, &part_dep_keys, &global_dep_keys, &mut deps, &mut features);

    // Insert MCP clients (src/<provider>/client.rs), guarding against collisions with part extra_files.
    for (client_path, client_src) in mcp_clients {
        if files.insert(client_path.clone(), client_src).is_some() {
            return Err(diag_at_line(&ir.path, ir.line, "E-COMPOSE-ASSET-CLASH", format!("emitted MCP client '{client_path}' collides with another file")));
        }
    }

    // Emit K14 direct capability modules (src/<provider>_direct.rs).
    let mut direct_by_prov: BTreeMap<&str, Vec<&AnalyzedLink>> = BTreeMap::new();
    for link in &analyzed.links {
        if link.over == Transport::Direct {
            direct_by_prov.entry(link.provider.as_str()).or_default().push(link);
        }
    }
    for (prov, links) in direct_by_prov {
        let direct_path = format!("src/{prov}_direct.rs");
        if files.insert(direct_path.clone(), emit_direct_module(ir, prov, &links)).is_some() {
            return Err(diag_at_line(&ir.path, ir.line, "E-COMPOSE-ASSET-CLASH", format!("emitted K14 capability module '{direct_path}' collides with another file")));
        }
    }

    crate::packs::emit_pack_workspace_crates(ir, analyzed, &mut files, &mut workspace_members)?;
    files.insert("src/main.rs".to_string(), emit_main_rs(ir, analyzed, &artifacts));
    if !ir.laws.is_empty() {
        files.insert("src/compose_laws.rs".to_string(), crate::laws_emit::emit_tests(ir, analyzed));
    }
    files.insert("Cargo.toml".to_string(), emit_cargo_toml(&ir.name, &deps, &dev_deps, &workspace_members, &features));
    files.insert("rust-toolchain.toml".to_string(), "[toolchain]\nchannel = \"stable\"\n".to_string());
    files.insert("boundary.lock".to_string(), render_boundary_lock(&analyzed.boundary_lock));

    for rel in files.keys().chain(binaries.keys()) {
        validate_rel_path(rel).map_err(|msg| diag_at_line(&ir.path, ir.line, "E-COMPOSE-ASSET-CLASH", msg))?;
    }
    Ok((files, binaries))
}

fn build_stub_artifact(ir: &ComposeIr, part_name: &str, part_dsl: Option<&str>, analyzed: &AnalyzedCompose) -> PartArtifact {
    let mut code = String::new();
    let _ = writeln!(code, "// Stub module emitted by r2r-compose standalone for '{part_name}'.");
    let _ = writeln!(code, "#![allow(dead_code)]");
    let _ = writeln!(code);
    let _ = writeln!(code, "pub fn run() -> std::process::ExitCode {{");
    let _ = writeln!(code, "    std::process::ExitCode::SUCCESS");
    let _ = writeln!(code, "}}");

    let mut direct_ops: BTreeMap<&str, &AnalyzedOp> = BTreeMap::new();
    for link in &analyzed.links {
        if link.over == Transport::Direct && link.provider == part_name {
            for op in &link.operations {
                direct_ops.entry(op.provider_op.as_str()).or_insert(op);
            }
        }
    }
    for (op_name, op) in direct_ops {
        let params: Vec<String> = op
            .input
            .iter()
            .map(|f| {
                let rty = if f.optional { format!("Option<{}>", f.ty.rust_type()) } else { f.ty.rust_type().to_string() };
                format!("_{}: {rty}", f.name)
            })
            .collect();
        let raw_ret = rust_ret_type(op.gives.as_deref());
        let ret = if op.gives.as_deref().is_some_and(|g| ir.shapes.contains_key(g)) {
            format!("crate::{part_name}_direct::{raw_ret}")
        } else {
            raw_ret
        };
        let _ = writeln!(code);
        if part_dsl == Some("zero_core") && !op.effects.contains(&r2r_core::Effect::Fallible) {
            let _ = writeln!(code, "pub fn {op_name}({}) -> {ret} {{", params.join(", "));
            let _ = writeln!(code, "    Default::default()");
            let _ = writeln!(code, "}}");
        } else {
            let _ = writeln!(code, "pub fn {op_name}({}) -> Result<{ret}, String> {{", params.join(", "));
            let _ = writeln!(code, "    Err(\"stub operation '{part_name}::{op_name}'\".to_string())");
            let _ = writeln!(code, "}}");
        }
    }

    PartArtifact::new(code)
}

fn apply_optional_part_features(
    ir: &ComposeIr,
    part_dep_keys: &BTreeMap<String, BTreeSet<String>>,
    global_dep_keys: &BTreeSet<String>,
    deps: &mut BTreeMap<String, ParsedDep>,
    features: &mut BTreeMap<String, BTreeSet<String>>,
) {
    let optional_parts: Vec<&str> = ir
        .parts
        .iter()
        .filter(|p| p.optional && matches!(p.kind, PartKind::DomainFile { .. }))
        .map(|p| p.name.as_str())
        .collect();
    if optional_parts.is_empty() {
        return;
    }

    let mut all_optional: BTreeMap<String, bool> = BTreeMap::new();
    for (name, keys) in part_dep_keys {
        let opt = ir.part(name).is_some_and(|p| p.optional);
        for k in keys {
            let entry = all_optional.entry(k.clone()).or_insert(true);
            *entry = *entry && opt;
        }
    }
    let optional_deps: BTreeSet<String> = all_optional
        .into_iter()
        .filter(|(k, opt)| *opt && !global_dep_keys.contains(k))
        .map(|(k, _)| k)
        .collect();

    for part in optional_parts {
        let feat = features.entry(part.to_string()).or_default();
        if let Some(keys) = part_dep_keys.get(part) {
            for k in keys {
                if optional_deps.contains(k) {
                    feat.insert(format!("dep:{k}"));
                }
            }
        }
        features
            .entry("default".to_string())
            .or_default()
            .insert(part.to_string());
    }

    for dep in &optional_deps {
        if let Some(spec) = deps.get_mut(dep) {
            spec.optional = Some(true);
        }
    }
}
fn emit_cargo_toml(
    name: &str,
    deps: &BTreeMap<String, ParsedDep>,
    dev_deps: &BTreeMap<String, ParsedDep>,
    workspace_members: &BTreeSet<String>,
    features: &BTreeMap<String, BTreeSet<String>>,
) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "[package]");
    let _ = writeln!(out, "name = \"{name}\"");
    let _ = writeln!(out, "version = \"0.1.0\"");
    let _ = writeln!(out, "edition = \"2021\"");
    if !workspace_members.is_empty() {
        let _ = writeln!(out);
        let _ = writeln!(out, "[workspace]");
        let members: Vec<String> = workspace_members.iter().map(|m| format!("\"{m}\"")).collect();
        let _ = writeln!(out, "members = [{}]", members.join(", "));
    }
    let _ = writeln!(out);
    let _ = writeln!(out, "[dependencies]");
    for (k, v) in deps {
        let _ = writeln!(out, "{k} = {}", render_dep_spec(v));
    }
    if !dev_deps.is_empty() {
        let _ = writeln!(out);
        let _ = writeln!(out, "[dev-dependencies]");
        for (k, v) in dev_deps {
            let _ = writeln!(out, "{k} = {}", render_dep_spec(v));
        }
    }
    if !features.is_empty() {
        let _ = writeln!(out);
        let _ = writeln!(out, "[features]");
        if !features.contains_key("default") {
            let _ = writeln!(out, "default = []");
        }
        for (k, vals) in features {
            let items: Vec<String> = vals.iter().map(|v| format!("\"{v}\"")).collect();
            let _ = writeln!(out, "{k} = [{}]", items.join(", "));
        }
    }
    let _ = writeln!(out);
    let _ = writeln!(out, "[lints.rust]");
    let _ = writeln!(out, "unexpected_cfgs = {{ level = \"warn\", check-cfg = ['cfg(kani)'] }}");
    let _ = writeln!(out);
    let _ = writeln!(out, "[profile.dev]");
    let _ = writeln!(out, "debug = \"line-tables-only\"");
    let _ = writeln!(out);
    let _ = writeln!(out, "[profile.dev.package.\"*\"]");
    let _ = writeln!(out, "debug = false");
    let _ = writeln!(out);
    let _ = writeln!(out, "[profile.release]");
    let _ = writeln!(out, "lto = \"thin\"");
    let _ = writeln!(out, "codegen-units = 1");
    let _ = writeln!(out, "\n[profile.fast-release]\ninherits = \"release\"\nopt-level = 2\nlto = false\ncodegen-units = 256");
    out
}

/// Build a domain-neutral ReflectionTable for universal InvariantSuite verification.
pub fn build_reflection(ir: &ComposeIr, analyzed: &AnalyzedCompose) -> ReflectionTable {
    let mut types: Vec<ReflectType> = ir
        .shapes
        .values()
        .map(|s| ReflectType {
            name: s.name.clone(),
            kind: "shape".to_string(),
            line: s.line,
            fields: s
                .fields
                .iter()
                .map(|f| ReflectField {
                    name: f.name.clone(),
                    kind: "field".to_string(),
                    dsl_type: f.ty.as_dsl().to_string(),
                    rust_type: f.ty.rust_type().to_string(),
                    optional: f.optional,
                    constraints: ConstraintSummary::default(),
                })
                .collect(),
        })
        .collect();

    crate::packs::append_pack_reflection(ir, &mut types);
    let mut entrypoints = Vec::new();
    for s in &analyzed.serve_parts {
        entrypoints.push(ReflectEntrypoint {
            name: format!("serve::{s}"),
            kind: "serve".to_string(),
            line: ir.output.line,
            input_type: None,
            return_type: "ExitCode".to_string(),
            effects: vec![Effect::Async, Effect::Net],
            declared_effects: None,
            fallible: false,
            uses_async: true,
        });
    }
    if let Some(ref e) = analyzed.entry_part {
        entrypoints.push(ReflectEntrypoint {
            name: format!("entry::{e}"),
            kind: "entry".to_string(),
            line: ir.output.line,
            input_type: None,
            return_type: "ExitCode".to_string(),
            effects: vec![Effect::Io],
            declared_effects: None,
            fallible: false,
            uses_async: false,
        });
    }
    for link in &analyzed.links {
        if link.operations.is_empty() {
            entrypoints.push(ReflectEntrypoint {
                name: format!("{}::{}::{}", link.consumer, link.provider, link.over.as_dsl()),
                kind: format!("connect_{}", link.over.as_dsl()),
                line: link.line,
                input_type: None,
                return_type: "()".to_string(),
                effects: vec![Effect::Io],
                declared_effects: None,
                fallible: false,
                uses_async: false,
            });
            continue;
        }
        for op in &link.operations {
            entrypoints.push(ReflectEntrypoint {
                name: format!("{}::{}::{}", link.consumer, link.provider, op.effective_name),
                kind: format!("connect_{}", link.over.as_dsl()),
                line: link.line,
                input_type: op.takes.clone(),
                return_type: rust_ret_type(op.gives.as_deref()),
                effects: op.effects.clone(),
                declared_effects: op.declared_effects.clone(),
                fallible: op.effects.contains(&Effect::Fallible),
                uses_async: op.effects.contains(&Effect::Async),
            });
        }
    }

    ReflectionTable {
        schema_version: REFLECTION_SCHEMA_VERSION,
        compiler: "r2r-compose".to_string(),
        domain: "compose".to_string(),
        root_keyword: "compose".to_string(),
        unit_name: ir.name.clone(),
        version: "0.1.0".to_string(),
        source: ir.path.clone(),
        pure_dsl: ir.pure_dsl,
        fips_strict: false,
        pqc_strict: false,
        rust_items_count: 0,
        types,
        entrypoints,
        helpers: Vec::new(),
        externs: Vec::new(),
        crates: Vec::new(),
        laws: crate::laws_emit::reflect(ir),
        resource_budget: None,
        schema_fp: String::new(),
    }
    .with_computed_fp()
}
