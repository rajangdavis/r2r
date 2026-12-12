//! Reader glue for struct declarations and Ruby module blocks.

use crate::ir::{CommandSpec, ParamsSpec};
use crate::reader::body_ext::{
    block_param_names, intern_body_regex, rewrite_regex_refs, unwrap_body_block, RmcpBodyExt,
};
use crate::reader::decl::{bad_loc, parse_type_list_node, resolve_type_name, TypeLookup};
use crate::reader::fragments::{DeclEntry, ModuleEntry};
use r2r_core::body::infer::{
    collect_probe_calls_from_block, lower_modules_and_methods, InferredCallSite,
    LoweredMethodsOutput, SharedBodyEnv,
};
use r2r_core::body::struct_methods::{MethodCompileCtx, MethodKind};
use r2r_core::body::{ExternSig, HelperSig};
use r2r_core::diagnostic::CompileError;
use r2r_core::prism_util::{self, ParsedFile};
use r2r_core::type_def_reader::{parse_module_node, parse_struct_call_with_methods};
use r2r_core::type_defs::{
    NewtypeSpec, ParsedMethodDef, ParsedModuleDef, StructSpec, TaggedEnumSpec,
};
use r2r_core::types::{ScalarType, Type};
use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, BTreeSet};

/// Structs declared with the DSL plus their parsed method bodies.
pub struct DeclaredStructs {
    pub specs: Vec<StructSpec>,
    pub methods: Vec<(String, Vec<ParsedMethodDef>)>,
    pub names: BTreeSet<String>,
}

/// Lowered module/struct-method specs plus the dispatch context for body lowering.
pub struct PreparedMethods {
    pub lowered: LoweredMethodsOutput,
    pub body_ctx: MethodCompileCtx,
}

/// Parse every struct declaration entry and register its name against seen types.
pub fn parse_declared_structs(
    entries: &[DeclEntry<'_>],
    parsed_units: &[ParsedFile<'_>],
    tagged_enum_names: &BTreeSet<String>,
    newtype_scalars: &BTreeMap<String, ScalarType>,
    seen_types: &mut BTreeSet<String>,
) -> Result<DeclaredStructs, CompileError> {
    let params_empty: BTreeSet<String> = BTreeSet::new();
    let mut specs = Vec::new();
    let mut methods = Vec::new();
    let mut names: BTreeSet<String> = BTreeSet::new();
    for entry in entries.iter().filter(|e| e.dsl.name == "struct") {
        let u = &parsed_units[entry.unit_idx];
        let lookup = TypeLookup {
            params: &params_empty,
            tagged_enums: tagged_enum_names,
            newtypes: newtype_scalars,
            structs: &names,
        };
        let resolve = |raw: &str| resolve_type_name(raw, &lookup);
        let (spec, defs) =
            parse_struct_call_with_methods(&u.path, u.source, entry.unit_idx, &entry.raw, resolve)?;
        if !seen_types.insert(spec.name.clone()) {
            return Err(bad_loc(
                &u.path,
                u.source,
                &entry.dsl.loc,
                "E-DUP-TYPE",
                format!("duplicate type declaration for {}", spec.name),
            ));
        }
        names.insert(spec.name.clone());
        methods.push((spec.name.clone(), defs));
        specs.push(spec);
    }
    Ok(DeclaredStructs { specs, methods, names })
}

/// Parse every Ruby module block discovered while flattening units.
pub fn parse_declared_modules(
    module_entries: &[ModuleEntry<'_>],
    parsed_units: &[ParsedFile<'_>],
    lookup: &TypeLookup<'_>,
    seen_types: &mut BTreeSet<String>,
) -> Result<Vec<ParsedModuleDef>, CompileError> {
    let mut out = Vec::new();
    for me in module_entries {
        let u = &parsed_units[me.unit_idx];
        let resolve = |raw: &str| resolve_type_name(raw, lookup);
        let def = parse_module_node(&u.path, u.source, me.unit_idx, &me.node, &resolve)?;
        if !seen_types.insert(def.name.clone()) {
            return Err(bad_loc(
                &u.path,
                u.source,
                &me.node.location(),
                "E-DUP-TYPE",
                format!("duplicate type declaration for {}", def.name),
            ));
        }
        out.push(def);
    }
    Ok(out)
}

/// Harvest call sites from bodies, lower module/struct methods, and return the dispatch context.
#[allow(clippy::too_many_arguments)]
pub fn prepare<'a>(
    parsed_units: &'a [ParsedFile<'a>],
    modules: &[ParsedModuleDef],
    struct_methods: &[(String, Vec<ParsedMethodDef>)],
    structs_map: &'a BTreeMap<String, Vec<(String, Type)>>,
    tagged_enum_map: &'a BTreeMap<String, TaggedEnumSpec>,
    newtype_map: &'a BTreeMap<String, NewtypeSpec>,
    extern_sigs: &'a BTreeMap<String, ExternSig>,
    embedded_map: &'a BTreeMap<String, String>,
    entries: &[DeclEntry<'a>],
    params_map: &BTreeMap<String, &ParamsSpec>,
    commands: &'a [CommandSpec],
    has_event_stream: bool,
    body_regexes: &RefCell<Vec<(String, String)>>,
    checked_ops: &RefCell<BTreeSet<String>>,
    stdlib_runtime: &RefCell<BTreeSet<String>>,
    uses_sqlite_runtime: &Cell<bool>,
    lookup: &TypeLookup<'_>,
) -> Result<PreparedMethods, CompileError> {
    let units: Vec<(String, String)> = parsed_units
        .iter()
        .map(|u| (u.path.clone(), u.source.to_string()))
        .collect();
    let helpers: BTreeMap<String, HelperSig> = BTreeMap::new();
    let ext = RmcpBodyExt { commands, has_event_stream };
    let env = SharedBodyEnv::new(
        structs_map,
        tagged_enum_map,
        newtype_map,
        &helpers,
        extern_sigs,
        embedded_map,
        &ext,
    );
    let probe = probe_ctx(modules, struct_methods);
    let mut seeds: Vec<InferredCallSite> = Vec::new();
    for entry in entries {
        if let Some(mut sites) = probe_entry(&env, entry, parsed_units, params_map, lookup, &probe) {
            seeds.append(&mut sites);
        }
    }
    let mut lowered = lower_modules_and_methods(&env, &units, modules, struct_methods, &seeds)?;
    for method in lowered
        .modules
        .iter_mut()
        .flat_map(|m| m.methods.iter_mut())
        .chain(lowered.struct_impls.iter_mut().flat_map(|s| s.methods.iter_mut()))
    {
        if !method.checked_ops.is_empty() {
            checked_ops.borrow_mut().extend(method.checked_ops.iter().cloned());
        }
        if !method.stdlib_runtime.is_empty() {
            stdlib_runtime.borrow_mut().extend(method.stdlib_runtime.iter().cloned());
        }
        if method.uses_sqlite_runtime {
            uses_sqlite_runtime.set(true);
        }
        if !method.regexes.is_empty() {
            let map: Vec<(String, String)> = method
                .regexes
                .iter()
                .map(|(old, pat)| (old.clone(), intern_body_regex(body_regexes, pat.clone())))
                .collect();
            method.body_code = rewrite_regex_refs(&method.body_code, &map);
            method.regexes.clear();
        }
    }
    let body_ctx = body_ctx(&lowered);
    Ok(PreparedMethods { lowered, body_ctx })
}

fn probe_ctx(
    modules: &[ParsedModuleDef],
    struct_methods: &[(String, Vec<ParsedMethodDef>)],
) -> MethodCompileCtx {
    let mut known_modules = BTreeSet::new();
    for m in modules {
        for d in &m.methods {
            known_modules.insert((m.name.clone(), d.name.clone()));
        }
    }
    let mut known_structs = BTreeSet::new();
    for (s, defs) in struct_methods {
        for d in defs {
            known_structs.insert((s.clone(), d.name.clone()));
        }
    }
    let ctx = MethodCompileCtx {
        known_struct_methods: known_structs,
        known_module_fns: known_modules,
        ..MethodCompileCtx::default()
    };
    MethodCompileCtx { infer_probe: true, ..ctx }
}

fn body_ctx(lowered: &LoweredMethodsOutput) -> MethodCompileCtx {
    let module_fns = lowered.module_sigs.clone();
    let struct_method_sigs = lowered.struct_method_sigs.clone();
    let known_module_fns = module_fns.keys().cloned().collect();
    let known_struct_methods = struct_method_sigs.keys().cloned().collect();
    MethodCompileCtx {
        kind: MethodKind::None,
        infer_probe: false,
        struct_method_sigs,
        module_fns,
        known_struct_methods,
        known_module_fns,
    }
}

#[allow(clippy::too_many_arguments)]
fn probe_entry<'a, E: r2r_core::domain::BodyExtension>(
    env: &SharedBodyEnv<'a, E>,
    entry: &DeclEntry<'a>,
    parsed_units: &'a [ParsedFile<'a>],
    params_map: &BTreeMap<String, &ParamsSpec>,
    lookup: &TypeLookup<'_>,
    probe: &MethodCompileCtx,
) -> Option<Vec<InferredCallSite>> {
    let u = &parsed_units[entry.unit_idx];
    let outer = entry.dsl.block.as_ref()?;
    match entry.dsl.name.as_str() {
        "helper" => {
            let params = helper_params(entry, u, lookup);
            collect_probe_calls_from_block(env, &u.path, u.source, params, probe.clone(), outer).ok()
        }
        "tool" | "resource" | "resource_template" => {
            let unwrapped = unwrap_body_block(outer);
            let block = unwrapped.as_ref().unwrap_or(outer);
            let pname = entry
                .dsl
                .kw_get("params")
                .and_then(prism_util::as_symbol_or_string);
            let params = block_params(block, pname.as_deref(), params_map);
            collect_probe_calls_from_block(env, &u.path, u.source, params, probe.clone(), block).ok()
        }
        _ => None,
    }
}

fn helper_params(entry: &DeclEntry<'_>, u: &ParsedFile<'_>, lookup: &TypeLookup<'_>) -> Vec<(String, Type)> {
    let args = entry
        .dsl
        .kw_get("args")
        .and_then(|n| parse_type_list_node(&u.path, u.source, n, lookup).ok())
        .unwrap_or_default();
    let Some(block) = entry.dsl.block.as_ref() else { return Vec::new() };
    let mut names = block_param_names(block);
    if names.len() != args.len() {
        if !names.is_empty() {
            return Vec::new();
        }
        names = (0..args.len()).map(|i| format!("arg{i}")).collect();
    }
    names.into_iter().zip(args).collect()
}

fn block_params(
    block: &ruby_prism::BlockNode<'_>,
    params_name: Option<&str>,
    params_map: &BTreeMap<String, &ParamsSpec>,
) -> Vec<(String, Type)> {
    let fields = |f: &&crate::ir::FieldSpec| {
        if f.optional && !f.ty.is_opt() {
            Type::opt(f.ty.clone())
        } else {
            f.ty.clone()
        }
    };
    let names = block_param_names(block);
    let Some(spec) = params_name.and_then(|n| params_map.get(n)).copied() else {
        return names.into_iter().map(|n| (n, Type::string())).collect();
    };
    if names.is_empty() {
        return spec.fields.iter().map(|f| (f.name.clone(), fields(&f))).collect();
    }
    names
        .into_iter()
        .map(|bname| {
            let ty = spec
                .fields
                .iter()
                .find(|f| f.name == bname)
                .map_or_else(Type::string, |f| fields(&f));
            (bname, ty)
        })
        .collect()
}

