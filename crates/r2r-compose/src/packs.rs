//! Unified Pack DAG parsing, validation, and per-pack Cargo workspace crate
//! emission for `r2r-compose`, backed by `r2r_core::packs`.

use crate::analyzer::AnalyzedCompose;
use crate::ir::{is_valid_crate_name, ComposeIr, ComposePackSpec};
use crate::reader_shapes::{diag_at_line, diag_err, loc_line};
use r2r_core::body::rust_string_literal;
use r2r_core::packs::{format_violations, topological_order, PackManifest};
use r2r_core::prism_util::{as_bool, as_string, as_symbol_or_string, block_children, DslCall};
use r2r_core::reflect::{ConstraintSummary, ReflectField, ReflectType};
use r2r_core::{CompileError, LineIndex};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

fn extract_name_atom(source: &str, node: &ruby_prism::Node<'_>) -> Option<String> {
    if let Some(s) = as_symbol_or_string(node) {
        return Some(s);
    }
    if let Some(c) = node.as_constant_read_node() {
        return Some(String::from_utf8_lossy(c.name().as_slice()).into_owned());
    }
    if let Some(cp) = node.as_constant_path_node() {
        let _ = source;
        let raw = std::str::from_utf8(cp.location().as_slice()).ok()?;
        return Some(raw.trim().trim_start_matches("::").to_string());
    }
    None
}

fn parse_name_or_list(
    path: &str,
    source: &str,
    node: &ruby_prism::Node<'_>,
    label: &str,
) -> Result<Vec<String>, CompileError> {
    if let Some(single) = extract_name_atom(source, node) {
        return Ok(vec![single]);
    }
    if let Some(arr) = node.as_array_node() {
        let mut out = Vec::new();
        for elem in arr.elements().iter() {
            let item = extract_name_atom(source, &elem).ok_or_else(|| {
                diag_err(
                    path,
                    source,
                    &elem.location(),
                    "E-COMPOSE-PACK-SYNTAX",
                    format!("{label} entries must be symbols, strings, or constants"),
                )
            })?;
            out.push(item);
        }
        return Ok(out);
    }
    Err(diag_err(
        path,
        source,
        &node.location(),
        "E-COMPOSE-PACK-SYNTAX",
        format!("{label} expects a name or array of names"),
    ))
}

/// Parse top-level `packs_workspace true | false` inside `compose`.
pub fn parse_packs_workspace(
    path: &str,
    source: &str,
    call: &DslCall<'_>,
) -> Result<bool, CompileError> {
    if call.pos.len() != 1 || !call.kw.is_empty() || call.block.is_some() {
        return Err(diag_err(
            path,
            source,
            &call.loc,
            "E-COMPOSE-PACK-SYNTAX",
            "expected packs_workspace true | false",
        ));
    }
    as_bool(&call.pos[0]).ok_or_else(|| {
        diag_err(
            path,
            source,
            &call.pos[0].location(),
            "E-COMPOSE-PACK-SYNTAX",
            "packs_workspace expects true or false",
        )
    })
}

/// Parse one `pack :name [, workspace: true, crate_name: "..."] do ... end` block.
pub fn parse_compose_pack(
    path: &str,
    source: &str,
    index: &LineIndex,
    call: &DslCall<'_>,
) -> Result<ComposePackSpec, CompileError> {
    if call.pos.len() != 1 {
        return Err(diag_err(
            path,
            source,
            &call.loc,
            "E-COMPOSE-PACK-SYNTAX",
            r#"expected pack :name [, workspace: true, crate_name: "..."] do ... end"#,
        ));
    }
    let Some(name) = as_symbol_or_string(&call.pos[0]) else {
        return Err(diag_err(
            path,
            source,
            &call.pos[0].location(),
            "E-COMPOSE-PACK-SYNTAX",
            "pack name must be a symbol or string",
        ));
    };

    let mut manifest = PackManifest {
        name,
        line: loc_line(index, source, &call.loc),
        ..PackManifest::default()
    };
    let mut crate_name: Option<String> = None;
    let mut workspace = false;

    for (k, kloc, v) in &call.kw {
        match k.as_str() {
            "workspace" => {
                workspace = as_bool(v).ok_or_else(|| {
                    diag_err(path, source, &v.location(), "E-COMPOSE-PACK-SYNTAX", "workspace: must be true or false")
                })?;
            }
            "crate_name" | "crate" => {
                let cname = as_symbol_or_string(v).ok_or_else(|| {
                    diag_err(path, source, &v.location(), "E-COMPOSE-PACK-SYNTAX", "crate_name: must be a symbol or string")
                })?;
                if !is_valid_crate_name(&cname) {
                    return Err(diag_err(
                        path,
                        source,
                        &v.location(),
                        "E-COMPOSE-CRATE-NAME",
                        format!("invalid pack crate_name '{cname}'; must match [a-z][a-z0-9_-]*"),
                    ));
                }
                crate_name = Some(cname);
            }
            "owns_tables" | "owns_table" => {
                manifest.owns_tables.extend(parse_name_or_list(path, source, v, k)?);
            }
            "depends_on" => {
                manifest.depends_on.extend(parse_name_or_list(path, source, v, k)?);
            }
            "exports" | "export" => {
                manifest.exports.extend(parse_name_or_list(path, source, v, k)?);
            }
            "mount" | "mount_prefix" => {
                let pfx = as_string(v).ok_or_else(|| {
                    diag_err(path, source, &v.location(), "E-COMPOSE-PACK-SYNTAX", "mount: must be a string")
                })?;
                manifest.mount_prefix = Some(pfx);
            }
            _ => {
                return Err(diag_err(
                    path,
                    source,
                    kloc,
                    "E-COMPOSE-PACK-SYNTAX",
                    format!("unknown pack option '{k}:'"),
                ));
            }
        }
    }

    if let Some(ref block) = call.block {
        for child in block_children(block, index, path, source)? {
            match child.name.as_str() {
                "owns_tables" | "owns_table" => {
                    for arg in &child.pos {
                        manifest.owns_tables.extend(parse_name_or_list(path, source, arg, &child.name)?);
                    }
                }
                "depends_on" => {
                    for arg in &child.pos {
                        manifest.depends_on.extend(parse_name_or_list(path, source, arg, &child.name)?);
                    }
                }
                "exports" | "export" => {
                    for arg in &child.pos {
                        manifest.exports.extend(parse_name_or_list(path, source, arg, &child.name)?);
                    }
                }
                "mount" | "mount_prefix" => {
                    let pfx = child.pos.first().and_then(as_string).ok_or_else(|| {
                        diag_err(path, source, &child.loc, "E-COMPOSE-PACK-SYNTAX", "mount requires a string prefix")
                    })?;
                    manifest.mount_prefix = Some(pfx);
                }
                "crate_name" => {
                    let cname = child.pos.first().and_then(as_symbol_or_string).ok_or_else(|| {
                        diag_err(path, source, &child.loc, "E-COMPOSE-PACK-SYNTAX", "crate_name requires a string or symbol")
                    })?;
                    if !is_valid_crate_name(&cname) {
                        return Err(diag_err(
                            path,
                            source,
                            &child.loc,
                            "E-COMPOSE-CRATE-NAME",
                            format!("invalid pack crate_name '{cname}'; must match [a-z][a-z0-9_-]*"),
                        ));
                    }
                    crate_name = Some(cname);
                }
                "workspace" => {
                    workspace = child.pos.first().and_then(as_bool).ok_or_else(|| {
                        diag_err(path, source, &child.loc, "E-COMPOSE-PACK-SYNTAX", "workspace requires true or false")
                    })?;
                }
                other => {
                    return Err(diag_err(
                        path,
                        source,
                        &child.loc,
                        "E-COMPOSE-PACK-SYNTAX",
                        format!("unknown statement '{other}' inside pack; expected owns_tables, depends_on, exports, mount, crate_name, or workspace"),
                    ));
                }
            }
        }
    }

    Ok(ComposePackSpec {
        manifest,
        crate_name,
        workspace,
    })
}

/// Validate declared compose packs with `r2r_core::packs::topological_order`
/// (which validates names, duplicates, self/unknown deps, cycles, table & mount conflicts).
pub fn validate_compose_packs(ir: &ComposeIr) -> Result<Vec<String>, CompileError> {
    if ir.packs.is_empty() {
        return Ok(Vec::new());
    }
    let manifests: Vec<PackManifest> = ir.packs.iter().map(|p| p.manifest.clone()).collect();
    let order = topological_order(&manifests)
        .map_err(|vs| CompileError::new(format_violations(&ir.path, &vs)))?;

    let mut seen_crates: BTreeSet<String> = BTreeSet::new();
    for p in &ir.packs {
        let cname = resolved_pack_crate_name(&ir.name, p);
        if !seen_crates.insert(cname.clone()) {
            return Err(diag_at_line(
                &ir.path,
                p.manifest.line,
                "E-COMPOSE-PACK-CRATE-DUPLICATE",
                format!("duplicate pack workspace crate name '{cname}'"),
            ));
        }
    }
    Ok(order)
}

/// Resolve the Cargo package name for a workspace pack crate.
pub fn resolved_pack_crate_name(compose_name: &str, pack: &ComposePackSpec) -> String {
    if let Some(ref custom) = pack.crate_name {
        return custom.clone();
    }
    if pack.manifest.name == compose_name {
        format!("{}_pack", pack.manifest.name)
    } else {
        pack.manifest.name.clone()
    }
}

/// Emit per-pack Cargo workspace member crates (`packs/<name>/Cargo.toml` and
/// `packs/<name>/src/lib.rs`) with `[dependencies]` wired strictly along `depends_on:`
/// DAG edges, and register each member in `workspace_members`.
pub fn emit_pack_workspace_crates(
    ir: &ComposeIr,
    analyzed: &AnalyzedCompose,
    files: &mut BTreeMap<String, String>,
    workspace_members: &mut BTreeSet<String>,
) -> Result<(), CompileError> {
    if ir.packs.is_empty() {
        return Ok(());
    }
    let by_name: BTreeMap<&str, &ComposePackSpec> = ir
        .packs
        .iter()
        .map(|p| (p.manifest.name.as_str(), p))
        .collect();

    let mut active: BTreeSet<&str> = BTreeSet::new();
    if ir.packs_workspace {
        active.extend(by_name.keys().copied());
    } else {
        let mut queue: Vec<&str> = ir
            .packs
            .iter()
            .filter(|p| p.workspace)
            .map(|p| p.manifest.name.as_str())
            .collect();
        while let Some(name) = queue.pop() {
            if active.insert(name) {
                if let Some(spec) = by_name.get(name) {
                    for dep in &spec.manifest.depends_on {
                        if !active.contains(dep.as_str()) {
                            queue.push(dep.as_str());
                        }
                    }
                }
            }
        }
    }
    if active.is_empty() {
        return Ok(());
    }

    let order: Vec<&str> = if analyzed.pack_order.is_empty() {
        active.iter().copied().collect()
    } else {
        analyzed
            .pack_order
            .iter()
            .map(String::as_str)
            .filter(|n| active.contains(n))
            .collect()
    };

    for name in order {
        let Some(&spec) = by_name.get(name) else { continue };
        let member_dir = format!("packs/{name}");
        let cargo_path = format!("{member_dir}/Cargo.toml");
        let lib_path = format!("{member_dir}/src/lib.rs");

        let cargo_toml = render_pack_cargo_toml(ir, spec, &by_name, &active);
        let lib_rs = render_pack_lib_rs(&spec.manifest);

        if files.insert(cargo_path.clone(), cargo_toml).is_some() {
            return Err(diag_at_line(
                &ir.path,
                spec.manifest.line,
                "E-COMPOSE-ASSET-CLASH",
                format!("emitted pack workspace file '{cargo_path}' collides with another file"),
            ));
        }
        if files.insert(lib_path.clone(), lib_rs).is_some() {
            return Err(diag_at_line(
                &ir.path,
                spec.manifest.line,
                "E-COMPOSE-ASSET-CLASH",
                format!("emitted pack workspace file '{lib_path}' collides with another file"),
            ));
        }
        workspace_members.insert(member_dir);
    }

    Ok(())
}

fn render_pack_cargo_toml(
    ir: &ComposeIr,
    spec: &ComposePackSpec,
    by_name: &BTreeMap<&str, &ComposePackSpec>,
    active: &BTreeSet<&str>,
) -> String {
    let pkg_name = resolved_pack_crate_name(&ir.name, spec);
    let mut out = String::new();
    let _ = writeln!(out, "[package]");
    let _ = writeln!(out, "name = \"{pkg_name}\"");
    let _ = writeln!(out, "version = \"0.1.0\"");
    let _ = writeln!(out, "edition = \"2021\"");
    let _ = writeln!(out);
    let _ = writeln!(out, "[dependencies]");
    let mut deps: Vec<&str> = spec
        .manifest
        .depends_on
        .iter()
        .map(String::as_str)
        .filter(|d| active.contains(d))
        .collect();
    deps.sort_unstable();
    deps.dedup();
    for dep in deps {
        if let Some(&dep_spec) = by_name.get(dep) {
            let dep_pkg = resolved_pack_crate_name(&ir.name, dep_spec);
            let _ = writeln!(out, "{dep_pkg} = {{ path = \"../{dep}\" }}");
        }
    }
    out
}

fn render_pack_lib_rs(manifest: &PackManifest) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "//! Generated pack boundary crate for `{}`.", manifest.name);
    let _ = writeln!(out, "#![forbid(unsafe_code)]");
    let _ = writeln!(out);
    let _ = writeln!(out, "pub const PACK_NAME: &str = {};", rust_string_literal(&manifest.name));
    let render_slice = |items: &[String]| -> String {
        let mut sorted: Vec<&str> = items.iter().map(String::as_str).collect();
        sorted.sort_unstable();
        sorted.dedup();
        sorted.into_iter().map(rust_string_literal).collect::<Vec<_>>().join(", ")
    };
    let _ = writeln!(out, "pub const OWNS_TABLES: &[&str] = &[{}];", render_slice(&manifest.owns_tables));
    let _ = writeln!(out, "pub const DEPENDS_ON: &[&str] = &[{}];", render_slice(&manifest.depends_on));
    let _ = writeln!(out, "pub const EXPORTS: &[&str] = &[{}];", render_slice(&manifest.exports));
    match manifest.mount_prefix.as_deref() {
        Some(pfx) => {
            let _ = writeln!(out, "pub const MOUNT_PREFIX: Option<&str> = Some({});", rust_string_literal(pfx));
        }
        None => {
            let _ = writeln!(out, "pub const MOUNT_PREFIX: Option<&str> = None;");
        }
    }
    out
}

/// Append declared pack boundaries into a compose `ReflectionTable`'s `types`.
pub fn append_pack_reflection(ir: &ComposeIr, types: &mut Vec<ReflectType>) {
    for p in &ir.packs {
        let m = &p.manifest;
        let mut fields = Vec::new();
        for (label, items) in [
            ("owns_tables", &m.owns_tables),
            ("depends_on", &m.depends_on),
            ("exports", &m.exports),
        ] {
            if !items.is_empty() {
                fields.push(ReflectField {
                    name: label.to_string(),
                    kind: "pack_meta".to_string(),
                    dsl_type: items.join("|"),
                    rust_type: format!("[{}]", items.join(", ")),
                    optional: false,
                    constraints: ConstraintSummary::default(),
                });
            }
        }
        if let Some(ref pfx) = m.mount_prefix {
            fields.push(ReflectField {
                name: "mount_prefix".to_string(),
                kind: "pack_meta".to_string(),
                dsl_type: pfx.clone(),
                rust_type: pfx.clone(),
                optional: false,
                constraints: ConstraintSummary::default(),
            });
        }
        types.push(ReflectType {
            name: format!("pack::{}", m.name),
            kind: "pack".to_string(),
            line: m.line,
            fields,
        });
    }
}

#[cfg(test)]
#[path = "packs_tests.rs"]
mod tests;
