pub mod bindings;
pub mod body_ext;
pub mod body_builtins;
pub mod body_calls;
pub mod body_control;
pub mod body_lower;
pub mod config;
pub mod decl;
pub mod fragments;
pub mod tools;

use crate::ir::{
    BindingSpec, CrateSpec, EnvSpec, ExternFnSpec, McpIr, ParamsSpec, SetOptions, TlsProfile,
    TransportSpec,
};
use body_ext::LowerCtx;
use config::{
    parse_env_call, parse_law_call, parse_rust_crate_call, parse_rust_file_call,
    parse_rust_fn_call, parse_set_call, parse_transport_call, propagate_transitive_effects,
    validate_transport_settings,
};
use decl::{
    bad_loc, bad_suggest, parse_budget_call, parse_enum_call, parse_newtype_call,
    parse_params_call, TypeLookup,
};
use r2r_core::body::{ExternSig, HelperSig};
use r2r_core::diagnostic::CompileError;
use r2r_core::prism_util::{self, ParsedFile};
use r2r_core::type_defs::{NewtypeSpec, TaggedEnumSpec};
use r2r_core::types::{ScalarType, Type};
use std::collections::{BTreeMap, BTreeSet};
use tools::{parse_helper_call, parse_prompt_call, parse_resource_call, parse_tool_call};

const KNOWN_MCP_DECLS: &[&str] = &[
    "params",
    "output",
    "record",
    "type",
    "enum",
    "newtype",
    "budget",
    "resource_budget",
    "tool",
    "resource",
    "resource_template",
    "prompt",
    "helper",
    "env",
    "secret",
    "setting",
    "rust_fn",
    "rust_item",
    "rust_file",
    "rust_crate",
    "use_bindings",
    "use_dsl",
    "transport",
    "set",
    "law",
];

/// Parse and semantically validate an `mcp "..." do ... end` specification.
pub fn read(path: &str, source: &str) -> Result<McpIr, CompileError> {
    let app_root = fragments::resolve_project_root(path);
    let mut use_dsls = Vec::new();
    let loaded = fragments::load_units(app_root.as_deref(), path, source, &mut use_dsls)?;

    let mut parsed_units: Vec<ParsedFile<'_>> = Vec::with_capacity(loaded.units.len());
    for unit in &loaded.units {
        parsed_units.push(ParsedFile::parse(&unit.path, &unit.source)?);
    }

    let top_calls = parsed_units[0].top_level_calls()?;
    if top_calls.is_empty() {
        return Err(CompileError::new(format!(
            r#"{path}: expected a top-level `mcp "name" do ... end` declaration"#
        )));
    }
    if top_calls.len() > 1 {
        return Err(bad_loc(
            path,
            source,
            &top_calls[1].loc,
            "E-SYNTAX",
            "expected a single top-level `mcp` declaration",
        ));
    }
    let root = &top_calls[0];
    if root.name != "mcp" {
        return Err(bad_suggest(
            path,
            source,
            &root.loc,
            "E-ROOT",
            format!("expected root keyword `mcp`, found `{}`", root.name),
            &root.name,
            ["mcp"],
        ));
    }
    let name = root
        .pos
        .first()
        .and_then(prism_util::as_symbol_or_string)
        .ok_or_else(|| {
            bad_loc(
                path,
                source,
                &root.loc,
                "E-SYNTAX",
                "`mcp` requires a server name string",
            )
        })?;
    let version = root
        .kw_get("version")
        .and_then(prism_util::as_string)
        .unwrap_or_else(|| "0.1.0".to_string());
    let title = root.kw_get("title").and_then(prism_util::as_string);
    let description = root.kw_get("description").and_then(prism_util::as_string);
    let instructions = root.kw_get("instructions").and_then(prism_util::as_string);
    if root.block.is_none() {
        return Err(bad_loc(
            path,
            source,
            &root.loc,
            "E-SYNTAX",
            format!(r#"`mcp "{name}"` requires a `do ... end` block"#),
        ));
    }

    let mut entries: Vec<fragments::DeclEntry<'_>> = Vec::new();
    fragments::flatten_unit_decls(0, &parsed_units, &loaded.fragment_links, KNOWN_MCP_DECLS, &mut entries)?;

    let mut options = SetOptions::default();
    let mut transport = TransportSpec::Stdio;
    let mut transport_entry_idx: Option<usize> = None;
    let mut resource_budget = None;
    let mut tagged_enums: Vec<TaggedEnumSpec> = Vec::new();
    let mut newtypes: Vec<NewtypeSpec> = Vec::new();
    let mut params_list: Vec<ParamsSpec> = Vec::new();
    let mut envs: Vec<EnvSpec> = Vec::new();
    let mut externs: Vec<ExternFnSpec> = Vec::new();
    let mut rust_items = Vec::new();
    let mut rust_files = Vec::new();
    let mut crates: Vec<CrateSpec> = Vec::new();
    let mut bindings = Vec::new();
    let mut bindings_specs: Vec<BindingSpec> = Vec::new();
    let mut laws = Vec::new();

    let mut seen_types = BTreeSet::new();
    let mut tagged_enum_names = BTreeSet::new();
    let mut newtype_scalars: BTreeMap<String, ScalarType> = BTreeMap::new();
    let mut params_names = BTreeSet::new();
    let mut binding_set = BTreeSet::new();
    let mut seen_laws = BTreeSet::new();

    // Pass 1a: options, transport, budget, enums, newtypes, raw Rust items, bindings.
    for (entry_idx, entry) in entries.iter().enumerate() {
        let u = &parsed_units[entry.unit_idx];
        let u_path = u.path.as_str();
        let u_src = u.source;
        let child = &entry.dsl;
        match child.name.as_str() {
            "set" => parse_set_call(u_path, u_src, child, &mut options)?,
            "transport" => {
                transport = parse_transport_call(u_path, u_src, child)?;
                transport_entry_idx = Some(entry_idx);
            }
            "budget" | "resource_budget" => {
                resource_budget = Some(parse_budget_call(u_path, u_src, &entry.raw)?);
            }
            "enum" => {
                let spec = parse_enum_call(u_path, u_src, &entry.raw)?;
                if !seen_types.insert(spec.name.clone()) {
                    return Err(bad_loc(
                        u_path,
                        u_src,
                        &child.loc,
                        "E-DUP-TYPE",
                        format!("duplicate type declaration `{}`", spec.name),
                    ));
                }
                tagged_enum_names.insert(spec.name.clone());
                tagged_enums.push(spec);
            }
            "newtype" => {
                let spec = parse_newtype_call(u_path, u_src, &entry.raw)?;
                if !seen_types.insert(spec.name.clone()) {
                    return Err(bad_loc(
                        u_path,
                        u_src,
                        &child.loc,
                        "E-DUP-TYPE",
                        format!("duplicate type declaration `{}`", spec.name),
                    ));
                }
                newtype_scalars.insert(spec.name.clone(), spec.inner);
                newtypes.push(spec);
            }
            "rust_item" => {
                let code = child
                    .pos
                    .first()
                    .and_then(prism_util::as_string)
                    .ok_or_else(|| {
                        bad_loc(
                            u_path,
                            u_src,
                            &child.loc,
                            "E-SYNTAX",
                            "`rust_item` requires a string",
                        )
                    })?;
                rust_items.push(code);
            }
            "rust_file" => rust_files.push(parse_rust_file_call(
                u_path,
                u_src,
                &u.index,
                child,
                app_root.as_deref(),
            )?),
            "rust_crate" => crates.push(parse_rust_crate_call(u_path, u_src, &u.index, child)?),
            "use_bindings" => {
                let b = child
                    .pos
                    .first()
                    .and_then(prism_util::as_symbol_or_string)
                    .ok_or_else(|| {
                        bad_loc(
                            u_path,
                            u_src,
                            &child.loc,
                            "E-SYNTAX",
                            "`use_bindings` requires a name",
                        )
                    })?;
                bindings::validate_binding_name(u_path, &b)?;
                if binding_set.insert(b.clone()) {
                    bindings.push(b.clone());
                    if let Some(ref root_dir) = app_root {
                        let spec = bindings::load_binding(root_dir, u_path, &b)?;
                        for c in &spec.crates {
                            if !crates.iter().any(|existing| existing.name == c.name) {
                                crates.push(c.clone());
                            }
                        }
                        bindings_specs.push(spec);
                    }
                }
            }
            "params" | "output" | "record" | "type" => {
                if let Some(pname) = child.pos.first().and_then(prism_util::as_symbol_or_string) {
                    params_names.insert(pname);
                }
            }
            _ => {}
        }
    }

    // Enforce pure-DSL policy immediately when `set :rust, :none` is active.
    if options.pure_dsl {
        if let Some(offender) = entries.iter().find(|e| {
            matches!(
                e.dsl.name.as_str(),
                "rust_item" | "rust_fn" | "rust_crate" | "rust_file"
            )
        }) {
            let u = &parsed_units[offender.unit_idx];
            return Err(bad_loc(
                &u.path,
                u.source,
                &offender.dsl.loc,
                "E-INV-RUST-ESCAPE",
                format!(
                    "pure-DSL mode (`set :rust, :none`) forbids `{}`",
                    offender.dsl.name
                ),
            ));
        }
    }

    let lookup = TypeLookup {
        params: &params_names,
        tagged_enums: &tagged_enum_names,
        newtypes: &newtype_scalars,
    };

    // Pass 1b: params/output/record/type, envs/secrets/settings, rust_fn, laws.
    let mut seen_externs = BTreeSet::new();
    for entry in &entries {
        let u = &parsed_units[entry.unit_idx];
        let u_path = u.path.as_str();
        let u_src = u.source;
        let child = &entry.dsl;
        match child.name.as_str() {
            "params" | "output" | "record" | "type" => {
                let spec = parse_params_call(u_path, u_src, &u.index, child, &lookup)?;
                if !seen_types.insert(spec.name.clone()) {
                    return Err(bad_loc(
                        u_path,
                        u_src,
                        &child.loc,
                        "E-DUP-TYPE",
                        format!("duplicate type declaration `{}`", spec.name),
                    ));
                }
                params_list.push(spec);
            }
            "env" | "secret" | "setting" => {
                envs.push(parse_env_call(u_path, u_src, &u.index, child, &lookup)?);
            }
            "rust_fn" => {
                let ext = parse_rust_fn_call(u_path, u_src, &u.index, child, &lookup)?;
                if !seen_externs.insert(ext.name.clone()) {
                    return Err(bad_loc(
                        u_path,
                        u_src,
                        &child.loc,
                        "E-DUP-EXTERN",
                        format!("duplicate `rust_fn` declaration `{}`", ext.name),
                    ));
                }
                externs.push(ext);
            }
            "law" => {
                let law = parse_law_call(u_path, u_src, &u.index, child)?;
                if !seen_laws.insert(law.name.clone()) {
                    return Err(bad_loc(
                        u_path,
                        u_src,
                        &child.loc,
                        "E-DUP-LAW",
                        format!("duplicate `law` declaration `{}`", law.name),
                    ));
                }
                laws.push(law);
            }
            _ => {}
        }
    }

    // Build shared symbol tables for body lowering.
    let structs_map: BTreeMap<String, Vec<(String, Type)>> = params_list
        .iter()
        .map(|p| {
            (
                p.name.clone(),
                p.fields
                    .iter()
                    .map(|f| (f.name.clone(), f.ty.clone()))
                    .collect(),
            )
        })
        .collect();
    let tagged_enum_map: BTreeMap<String, TaggedEnumSpec> = tagged_enums
        .iter()
        .map(|e| (e.name.clone(), e.clone()))
        .collect();
    let newtype_map: BTreeMap<String, NewtypeSpec> = newtypes
        .iter()
        .map(|n| (n.name.clone(), n.clone()))
        .collect();
    let extern_sigs: BTreeMap<String, ExternSig> = externs
        .iter()
        .map(|ex| {
            (
                ex.name.clone(),
                ExternSig::new(ex.arg_types.clone(), ex.return_ty.clone())
                    .with_fallible(ex.fallible)
                    .with_async(ex.is_async),
            )
        })
        .collect();
    let extern_specs: BTreeMap<String, ExternFnSpec> = externs
        .iter()
        .map(|ex| (ex.name.clone(), ex.clone()))
        .collect();
    let settings_map: BTreeMap<String, EnvSpec> = envs
        .iter()
        .map(|e| (e.name.clone(), e.clone()))
        .collect();
    if let Some(tidx) = transport_entry_idx {
        let t_entry = &entries[tidx];
        let tu = &parsed_units[t_entry.unit_idx];
        validate_transport_settings(&tu.path, tu.source, &t_entry.dsl.loc, &transport, &settings_map)?;
    }
    let bindings_by_module: BTreeMap<String, BindingSpec> = bindings_specs
        .iter()
        .map(|b| (b.module_name.clone(), b.clone()))
        .collect();

    // Pass 2a: compile helpers so tools/resources/prompts can call them.
    let mut helpers = Vec::new();
    let mut helper_sigs: BTreeMap<String, HelperSig> = BTreeMap::new();
    for entry in &entries {
        if entry.dsl.name != "helper" {
            continue;
        }
        let u = &parsed_units[entry.unit_idx];
        let lctx = LowerCtx {
            path: &u.path,
            source: u.source,
            helpers: &helper_sigs,
            externs: &extern_sigs,
            extern_specs: &extern_specs,
            settings: &settings_map,
            structs: &structs_map,
            tagged_enums: &tagged_enum_map,
            newtypes: &newtype_map,
            bindings: &binding_set,
            binding_specs: &bindings_by_module,
        };
        let helper = parse_helper_call(&u.path, u.source, &u.index, &entry.dsl, &lookup, &lctx)?;
        if helper_sigs.contains_key(&helper.name) || extern_sigs.contains_key(&helper.name) {
            return Err(bad_loc(
                &u.path,
                u.source,
                &entry.dsl.loc,
                "E-DUP-HELPER",
                format!("duplicate helper or extern symbol `{}`", helper.name),
            ));
        }
        helper_sigs.insert(
            helper.name.clone(),
            HelperSig::new(helper.arg_types.clone(), helper.return_ty.clone())
                .with_fallible(helper.body.fallible)
                .with_async(helper.body.uses_async, None),
        );
        helpers.push(helper);
    }

    // Pass 2b: compile tools, resources, and prompts.
    let params_map: BTreeMap<String, &ParamsSpec> = params_list
        .iter()
        .map(|p| (p.name.clone(), p))
        .collect();

    let mut tools_list = Vec::new();
    let mut resources = Vec::new();
    let mut prompts = Vec::new();
    let mut seen_tools = BTreeSet::new();
    let mut seen_resources = BTreeSet::new();
    let mut seen_prompts = BTreeSet::new();

    for entry in &entries {
        let u = &parsed_units[entry.unit_idx];
        let lctx = LowerCtx {
            path: &u.path,
            source: u.source,
            helpers: &helper_sigs,
            externs: &extern_sigs,
            extern_specs: &extern_specs,
            settings: &settings_map,
            structs: &structs_map,
            tagged_enums: &tagged_enum_map,
            newtypes: &newtype_map,
            bindings: &binding_set,
            binding_specs: &bindings_by_module,
        };
        match entry.dsl.name.as_str() {
            "tool" => {
                let tool = parse_tool_call(
                    &u.path,
                    u.source,
                    &u.index,
                    &entry.dsl,
                    &params_map,
                    &lookup,
                    &lctx,
                )?;
                if !seen_tools.insert(tool.name.clone()) {
                    return Err(bad_loc(
                        &u.path,
                        u.source,
                        &entry.dsl.loc,
                        "E-DUP-TOOL",
                        format!("duplicate tool declaration `{}`", tool.name),
                    ));
                }
                tools_list.push(tool);
            }
            "resource" | "resource_template" => {
                let res = parse_resource_call(
                    &u.path,
                    u.source,
                    &u.index,
                    &entry.dsl,
                    &params_map,
                    &lctx,
                )?;
                if !seen_resources.insert(res.name.clone()) {
                    return Err(bad_loc(
                        &u.path,
                        u.source,
                        &entry.dsl.loc,
                        "E-DUP-RESOURCE",
                        format!("duplicate resource declaration `{}`", res.name),
                    ));
                }
                resources.push(res);
            }
            "prompt" => {
                let prompt = parse_prompt_call(
                    &u.path,
                    u.source,
                    &u.index,
                    &entry.dsl,
                    &params_map,
                    &lctx,
                )?;
                if !seen_prompts.insert(prompt.name.clone()) {
                    return Err(bad_loc(
                        &u.path,
                        u.source,
                        &entry.dsl.loc,
                        "E-DUP-PROMPT",
                        format!("duplicate prompt declaration `{}`", prompt.name),
                    ));
                }
                prompts.push(prompt);
            }
            _ => {}
        }
    }

    // Resolve opt-in TLS profile on HTTP transport from FIPS / PQC strict flags (D10).
    if let TransportSpec::Http {
        ref mut tls_profile,
        ..
    } = transport
    {
        *tls_profile = match (options.fips_strict, options.pqc_strict) {
            (true, true) => TlsProfile::RustlsFipsPqcHybrid,
            (true, false) => TlsProfile::RustlsFips,
            (false, true) => TlsProfile::RustlsPqcHybrid,
            (false, false) => *tls_profile,
        };
    }

    propagate_transitive_effects(
        &externs,
        &mut helpers,
        &mut tools_list,
        &mut resources,
        &mut prompts,
    );

    Ok(McpIr {
        name,
        version,
        title,
        description,
        instructions,
        source: path.to_string(),
        transport,
        params: params_list,
        tagged_enums,
        newtypes,
        tools: tools_list,
        resources,
        prompts,
        envs,
        helpers,
        externs,
        rust_items,
        rust_files,
        crates,
        bindings,
        bindings_specs,
        use_dsls,
        laws,
        resource_budget,
        options,
    })
}

