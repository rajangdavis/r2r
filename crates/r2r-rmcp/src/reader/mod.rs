pub mod auth;
pub mod bindings;
pub mod body_ext;
pub mod body_builtins;
pub mod body_calls;
mod body_stdlib;
pub mod body_control;
pub mod body_lower;
pub mod body_sql;
pub mod commands;
pub mod config;
pub mod decl;
mod events;
pub mod fragments;
mod known_decls;
mod modules;
pub mod rust_bindings;
pub mod secret_check;
pub mod packs;
pub mod sql;
pub mod tools;
pub mod transport;

use crate::ir::{
    BindingSpec, CommandSpec, CrateSpec, EnvSpec, EventStreamSpec, ExternFnSpec, McpIr,
    ParamsSpec, SetOptions, TlsProfile, TransportSpec,
};
use body_ext::LowerCtx;
use known_decls::KNOWN_MCP_DECLS;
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

    let mut module_entries: Vec<fragments::ModuleEntry<'_>> = Vec::new();
    let mut entries: Vec<fragments::DeclEntry<'_>> = Vec::new();
    fragments::flatten_unit_decls(0, &parsed_units, &loaded.fragment_links, KNOWN_MCP_DECLS, &mut module_entries, &mut entries)?;
    let sql_mode = sql::is_sql_mode(&entries);

    let mut options = SetOptions::default();
    let mut auth = None;
    let mut telemetry = None;
    let (mut packs, mut pack_symbols, mut pack_accesses) = (Vec::new(), Vec::new(), Vec::new());
    let mut transport = TransportSpec::Stdio;
    let mut transport_entry_idx: Option<usize> = None;
    let mut event_stream: Option<EventStreamSpec> = None;
    let mut event_stream_entry_idx: Option<usize> = None;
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
    let (mut embedded_files, mut seen_embeds) = (Vec::new(), BTreeSet::new());
    let (mut commands, mut seen_commands): (Vec<CommandSpec>, BTreeSet<String>) = (Vec::new(), BTreeSet::new());

    let mut seen_types = BTreeSet::new();
    let mut tagged_enum_names = BTreeSet::new();
    let mut newtype_scalars: BTreeMap<String, ScalarType> = BTreeMap::new();
    let mut params_names = BTreeSet::new();
    let mut binding_set = BTreeSet::new();
    let mut seen_laws = BTreeSet::new();

    for (entry_idx, entry) in entries.iter().enumerate() {
        let u = &parsed_units[entry.unit_idx];
        let u_path = u.path.as_str();
        let u_src = u.source;
        let child = &entry.dsl;
        match child.name.as_str() {
            "set" => parse_set_call(u_path, u_src, child, &mut options)?,
            "auth" => auth = Some(auth::parse_auth_call(u_path, u_src, &u.index, child, auth.as_ref())?),
            "telemetry" => telemetry = Some(r2r_otel::dsl::parse_telemetry_dsl_call(u_path, u_src, child, &u.index, telemetry.is_some())?),
            "pack" => packs.push(packs::parse_pack_call(u_path, u_src, &u.index, child)?),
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
            "embed_file" => fragments::parse_embed_file_entry(u_path, u_src, &u.index, child, app_root.as_deref(), &mut seen_embeds, &mut embedded_files)?,
            "command" => commands::push_command_call(u_path, u_src, &u.index, child, &mut seen_commands, &mut commands)?,
            "event_stream" => {
                if event_stream.is_some() {
                    return Err(bad_loc(
                        u_path,
                        u_src,
                        &child.loc,
                        "E-DUP-EVENT-STREAM",
                        "duplicate `event_stream` declaration",
                    ));
                }
                event_stream = Some(events::parse_event_stream_call(u_path, u_src, child)?);
                event_stream_entry_idx = Some(entry_idx);
            }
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
                if child.name == "record" && sql_mode {
                    // SQL-mode record is parsed by r2r-sql below.
                } else if let Some(pname) = child.pos.first().and_then(prism_util::as_symbol_or_string) {
                    params_names.insert(pname);
                }
            }
            _ => {}
        }
    }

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

    let declared = modules::parse_declared_structs(&entries, &parsed_units, &tagged_enum_names, &newtype_scalars, &mut seen_types)?;
    let lookup = TypeLookup {
        params: &params_names,
        tagged_enums: &tagged_enum_names,
        newtypes: &newtype_scalars,
        structs: &declared.names,
    };

    let mut seen_externs = BTreeSet::new();
    for entry in &entries {
        let u = &parsed_units[entry.unit_idx];
        let u_path = u.path.as_str();
        let u_src = u.source;
        let child = &entry.dsl;
        match child.name.as_str() {
            "params" | "output" | "record" | "type" => {
                if child.name == "record" && sql_mode {
                    continue;
                }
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

    let parsed_modules = modules::parse_declared_modules(&module_entries, &parsed_units, &lookup, &mut seen_types)?;
    let sql_surface = sql::parse_sql_surface(
        path,
        source,
        &name,
        &version,
        options.pure_dsl,
        &entries,
        &parsed_units,
    )?;
    let (sql_ir, sql_queries, sql_executes, sql_pack_symbols) = match sql_surface {
        Some(surface) => (surface.ir, surface.queries, surface.executes, surface.pack_symbols),
        None => (
            r2r_sql::SqlIr::empty(name.clone(), version.clone(), path.to_string()),
            BTreeMap::new(),
            BTreeMap::new(),
            Vec::new(),
        ),
    };
    pack_symbols.extend(sql_pack_symbols);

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
        .chain(declared.specs.iter().map(|s| (s.name.clone(), s.fields.clone())))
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
    if let (Some(ref es), Some(eidx)) = (&event_stream, event_stream_entry_idx) {
        let e_entry = &entries[eidx];
        let eu = &parsed_units[e_entry.unit_idx];
        events::validate_event_stream(&eu.path, eu.source, &e_entry.dsl.loc, es, &transport)?;
    }
    let bindings_by_module: BTreeMap<String, BindingSpec> = bindings_specs
        .iter()
        .map(|b| (b.module_name.clone(), b.clone()))
        .collect();

    let body_regexes = std::cell::RefCell::new(Vec::<(String, String)>::new());
    let embedded_map: BTreeMap<String, String> = embedded_files.iter().map(|e| (e.as_name.clone(), r2r_core::embedded_file_const(&e.as_name))).collect();
    let stdlib_runtime = std::cell::RefCell::new(BTreeSet::<String>::new());
    let checked_ops = std::cell::RefCell::new(BTreeSet::<String>::new());
    let uses_sqlite_runtime = std::cell::Cell::new(false);

    let params_map: BTreeMap<String, &ParamsSpec> = params_list
        .iter()
        .map(|p| (p.name.clone(), p))
        .collect();
    let has_event_stream = event_stream.is_some();
    let prepared = modules::prepare(&parsed_units, &parsed_modules, &declared.methods, &structs_map, &tagged_enum_map, &newtype_map, &extern_sigs, &embedded_map, &entries, &params_map, &commands, has_event_stream, &body_regexes, &checked_ops, &stdlib_runtime, &uses_sqlite_runtime, &lookup)?;
    let body_ctx = prepared.body_ctx; let lowered = prepared.lowered;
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
            sql_queries: &sql_queries,
            sql_executes: &sql_executes,
            db_access: false,
            body_regexes: &body_regexes,
            embedded_files: &embedded_map, stdlib_runtime: &stdlib_runtime, checked_ops: &checked_ops, uses_sqlite_runtime: &uses_sqlite_runtime, commands: &commands, has_event_stream,
            method_ctx: &body_ctx,
        };
        let helper = parse_helper_call(&u.path, u.source, &u.index, &entry.dsl, &lookup, &lctx)?;
        if let Some(ref p) = entry.pack { pack_symbols.push(r2r_core::packs::PackSymbol { pack: p.clone(), name: helper.name.clone(), line: helper.line }); }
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
            sql_queries: &sql_queries,
            sql_executes: &sql_executes,
            db_access: true,
            body_regexes: &body_regexes,
            embedded_files: &embedded_map, stdlib_runtime: &stdlib_runtime, checked_ops: &checked_ops, uses_sqlite_runtime: &uses_sqlite_runtime, commands: &commands, has_event_stream,
            method_ctx: &body_ctx,
        };
        match entry.dsl.name.as_str() {
            "tool" => {
                let tool = parse_tool_call(&u.path, u.source, &u.index, &entry.dsl, &params_map, &lookup, &lctx, auth.as_ref(), (entry.pack.as_deref(), !packs.is_empty()))?;
                let tpack = tool.pack.as_deref().or(entry.pack.as_deref());
                if let Some(p) = tpack { pack_symbols.push(r2r_core::packs::PackSymbol { pack: p.to_string(), name: tool.name.clone(), line: tool.line }); }
                packs::extract_tool_pack_accesses(&u.path, u.source, &u.index, &entry.dsl, &tool.name, tpack, &tool.body.used_helpers, &mut pack_accesses)?;
                if tpack.is_some() {
                    packs::extract_db_symbol_accesses(&tool.name, tpack, &tool.body.rust_code, tool.line, &mut pack_accesses);
                }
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

    packs::record_pack_export_symbols(&packs, &mut pack_symbols);
    let ir = McpIr {
        name, version, title, description, instructions, source: path.to_string(), transport,
        params: params_list, tagged_enums, newtypes, tools: tools_list, resources, prompts, envs,
        helpers, externs, rust_items, rust_files, crates, bindings, bindings_specs, use_dsls, laws,
        resource_budget, auth, telemetry, packs, pack_symbols, pack_accesses, sql: sql_ir,
        body_regexes: body_regexes.into_inner(),
        embedded_files, stdlib_runtime: stdlib_runtime.into_inner(), checked_ops: checked_ops.into_inner(), uses_sqlite_runtime: uses_sqlite_runtime.get(), commands,
        event_stream,
        structs: declared.specs, modules: lowered.modules, struct_impls: lowered.struct_impls,
        options,
    };
    packs::validate_mcp_packs(&ir)?;
    Ok(ir)
}

