use crate::schema::{CliIr, FieldKind, NumBound};
use r2r_core::reflect::{
    ConstraintSummary, Effect, ReflectCrate, ReflectEntrypoint, ReflectExtern, ReflectField,
    ReflectHelper, ReflectLaw, ReflectType, ReflectionTable, REFLECTION_SCHEMA_VERSION,
};
use r2r_core::type_defs::reflect_module_methods;
use r2r_core::{infer_transitive_effects, normalize_effects};
use std::collections::{BTreeMap, BTreeSet};

/// Build a domain-neutral [`ReflectionTable`] from a lowered [`CliIr`].
pub fn build_reflection(ir: &CliIr) -> ReflectionTable {
    let extern_effects: BTreeMap<&str, Vec<Effect>> = ir
        .externs
        .iter()
        .map(|e| {
            let mut effs = vec![Effect::Extern];
            if e.fallible {
                effs.push(Effect::Fallible);
            }
            (e.name.as_str(), normalize_effects(effs))
        })
        .collect();

    let mut direct_helper_effects: BTreeMap<String, Vec<Effect>> = BTreeMap::new();
    let mut helper_call_graph: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for h in &ir.helpers {
        let mut effs = Vec::new();
        if h.body.fallible {
            effs.push(Effect::Fallible);
        }
        if h.body.uses_async {
            effs.push(Effect::Async);
        }
        for ext in &h.body.used_externs {
            if let Some(ext_effs) = extern_effects.get(ext.as_str()) {
                effs.extend(ext_effs.iter().copied());
            } else {
                effs.push(Effect::Extern);
            }
        }
        direct_helper_effects.insert(h.name.clone(), normalize_effects(effs));
        helper_call_graph.insert(h.name.clone(), h.body.used_helpers.clone());
    }
    let helper_effects = infer_transitive_effects(&direct_helper_effects, &helper_call_graph);

    let types = ir
        .args
        .iter()
        .map(|a| ReflectType {
            name: a.name.clone(),
            kind: "args".to_string(),
            line: a.line,
            fields: a
                .fields
                .iter()
                .map(|f| ReflectField {
                    name: f.name.clone(),
                    kind: match f.kind {
                        FieldKind::Arg => "arg",
                        FieldKind::Option => "option",
                        FieldKind::Flag => "flag",
                    }
                    .to_string(),
                    dsl_type: f.dsl_type.clone(),
                    rust_type: f.ty.rust_type(),
                    optional: f.optional,
                    constraints: ConstraintSummary {
                        min: f.min.map(format_num_bound),
                        max: f.max.map(format_num_bound),
                        min_length: f.min_length,
                        max_length: f.max_length,
                        pattern: f.pattern.clone(),
                        enum_values: f.enum_values.clone(),
                        min_items: f.min_items,
                        max_items: f.max_items,
                    },
                })
                .collect(),
        })
        .collect();

    let entrypoints = ir
        .commands
        .iter()
        .chain(ir.root_command.iter())
        .map(|c| {
            let mut effects = Vec::new();
            if c.body.fallible {
                effects.push(Effect::Fallible);
            }
            if c.body.uses_async {
                effects.push(Effect::Async);
            }
            for ext in &c.body.used_externs {
                if let Some(ext_effs) = extern_effects.get(ext.as_str()) {
                    effects.extend(ext_effs.iter().copied());
                } else {
                    effects.push(Effect::Extern);
                }
            }
            for dep in &c.body.used_helpers {
                if let Some(dep_effs) = helper_effects.get(dep) {
                    effects.extend(dep_effs.iter().copied());
                }
            }
            ReflectEntrypoint {
                name: c.name.clone(),
                kind: "command".to_string(),
                line: c.line,
                input_type: c.args_struct.clone(),
                return_type: "String".to_string(),
                effects: normalize_effects(effects),
                declared_effects: None,
                fallible: c.body.fallible,
                uses_async: c.body.uses_async,
            }
        })
        .collect();

    let mut helpers: Vec<ReflectHelper> = ir
        .helpers
        .iter()
        .map(|h| {
            let mut params: Vec<String> = h
                .params
                .iter()
                .map(|(pname, pty)| format!("{pname}: {}", pty.rust_type()))
                .collect();
            for k in &h.kw {
                if k.required {
                    params.push(format!("{}: {}", k.name, k.ty.rust_type()));
                } else if let Some(def) = &k.default_rust {
                    params.push(format!("{}: {} = {def}", k.name, k.ty.rust_type()));
                } else {
                    params.push(format!("{}: {}", k.name, k.ty.rust_type()));
                }
            }
            ReflectHelper {
                name: h.name.clone(),
                line: h.line,
                params,
                return_type: h.returns.rust_type(),
                fallible: h.body.fallible,
                used_in_runtime: h.used_in_runtime,
                used_in_laws: h.used_in_laws,
                effects: helper_effects
                    .get(&h.name)
                    .cloned()
                    .unwrap_or_else(|| vec![Effect::Pure]),
                declared_effects: None,
            }
        })
        .collect();
    helpers.extend(reflect_module_methods(&ir.modules, &ir.struct_impls));

    let externs = ir
        .externs
        .iter()
        .map(|e| ReflectExtern {
            name: e.name.clone(),
            line: e.line,
            params: e.args.iter().map(|t| t.rust_type()).collect(),
            return_type: e.returns.rust_type(),
            fallible: e.fallible,
            effects: extern_effects
                .get(e.name.as_str())
                .cloned()
                .unwrap_or_else(|| vec![Effect::Extern]),
        })
        .collect();

    let crates = ir
        .crates
        .iter()
        .map(|c| ReflectCrate {
            name: c.name.clone(),
            version: c.version.clone(),
        })
        .collect();

    let laws = ir
        .laws
        .iter()
        .map(|l| ReflectLaw {
            name: l.name.clone(),
            line: l.line,
            forall: l.forall.clone(),
            cases: l.cases,
            is_property: l.forall.is_some(),
            target_effects: Vec::new(),
        })
        .collect();

    ReflectionTable {
        schema_version: REFLECTION_SCHEMA_VERSION,
        compiler: "r2r-clap".to_string(),
        domain: "terminal".to_string(),
        root_keyword: "cli".to_string(),
        unit_name: ir.name.clone(),
        version: ir.version.clone(),
        source: ir.source.clone(),
        pure_dsl: ir.pure_dsl,
        fips_strict: ir.fips_strict,
        pqc_strict: ir.pqc_strict,
        rust_items_count: ir.rust_items.len(),
        types,
        entrypoints,
        helpers,
        externs,
        crates,
        laws,
        resource_budget: None,
        schema_fp: String::new(),
    }
    .with_computed_fp()
}

fn format_num_bound(bound: NumBound) -> String {
    match bound {
        NumBound::Int(v) => v.to_string(),
        NumBound::Float(v) => v.to_string(),
    }
}
