use crate::ir::{
    EnvSpec, ExternFnSpec, HelperSpec, LawSpec, PromptSpec, ResourceSpec, SetOptions, ToolSpec,
};
use crate::reader::decl::{
    bad_loc, bad_suggest, line_of, node_literal_to_string, parse_type_node, TypeLookup,
};
use r2r_core::diagnostic::{CompileError, LineIndex};
use r2r_core::effects::{infer_transitive_effects, normalize_effects};
use r2r_core::prism_util::{self, DslCall};
use r2r_core::reflect::Effect;
use r2r_core::types::Type;
use std::collections::{BTreeMap, BTreeSet};

pub use super::rust_bindings::*;
pub use super::transport::*;

pub fn parse_env_call(
    path: &str,
    source: &str,
    index: &LineIndex,
    call: &DslCall<'_>,
    lookup: &TypeLookup<'_>,
) -> Result<EnvSpec, CompileError> {
    let name = call
        .pos
        .first()
        .and_then(prism_util::as_symbol_or_string)
        .ok_or_else(|| {
            bad_loc(
                path,
                source,
                &call.loc,
                "E-SYNTAX",
                format!("`{}` requires a name symbol or string", call.name),
            )
        })?;
    let env_var = call
        .kw_get("env")
        .and_then(prism_util::as_string)
        .unwrap_or_else(|| name.to_ascii_uppercase());
    let secret = call.name == "secret"
        || call
            .kw_get("secret")
            .and_then(prism_util::as_bool)
            .unwrap_or(false);
    let optional = call
        .kw_get("optional")
        .and_then(prism_util::as_bool)
        .unwrap_or(false);
    let default = call.kw_get("default").map(node_literal_to_string);
    let description = call.kw_get("description").and_then(prism_util::as_string);
    let ty = match call.kw_get("type") {
        Some(n) => parse_type_node(path, source, n, lookup)?.1,
        None => Type::string(),
    };
    Ok(EnvSpec {
        name,
        env_var,
        secret,
        optional,
        default,
        ty,
        description,
        line: line_of(index, source, &call.loc),
    })
}

pub fn parse_set_call(
    path: &str,
    source: &str,
    call: &DslCall<'_>,
    options: &mut SetOptions,
) -> Result<(), CompileError> {
    let key = call
        .pos
        .first()
        .and_then(prism_util::as_symbol_or_string)
        .ok_or_else(|| {
            bad_loc(
                path,
                source,
                &call.loc,
                "E-SYNTAX",
                "`set` requires an option key",
            )
        })?;
    let val = call
        .pos
        .get(1)
        .and_then(prism_util::as_symbol_or_string)
        .ok_or_else(|| {
            bad_loc(
                path,
                source,
                &call.loc,
                "E-SYNTAX",
                "`set` requires a value",
            )
        })?;
    match (key.as_str(), val.as_str()) {
        ("rust", v) => match r2r_core::parse_rust_policy_value(v) {
            Some(r2r_core::RustEscapePolicy::None) => options.pure_dsl = true,
            Some(r2r_core::RustEscapePolicy::Allow) => options.pure_dsl = false,
            None => {
                return Err(bad_loc(path, source, &call.pos[1].location(), "E-SET", format!("invalid value `{val}` for `set :{key}`")));
            }
        },
        ("fips", "strict") => options.fips_strict = true,
        ("fips", "off") => options.fips_strict = false,
        ("pqc", "strict") => options.pqc_strict = true,
        ("pqc", "off") => options.pqc_strict = false,
        ("fips" | "pqc", _) => {
            return Err(bad_loc(
                path,
                source,
                &call.pos[1].location(),
                "E-SET",
                format!("invalid value `{val}` for `set :{key}`"),
            ));
        }
        _ => {
            return Err(bad_suggest(
                path,
                source,
                &call.pos[0].location(),
                "E-SET",
                format!("unknown `set` option `{key}`"),
                &key,
                ["rust", "fips", "pqc"],
            ));
        }
    }
    Ok(())
}

pub fn parse_law_call(
    path: &str,
    source: &str,
    index: &LineIndex,
    call: &DslCall<'_>,
) -> Result<LawSpec, CompileError> {
    let name = call
        .pos
        .first()
        .and_then(prism_util::as_symbol_or_string)
        .ok_or_else(|| {
            bad_loc(
                path,
                source,
                &call.loc,
                "E-SYNTAX",
                "`law` requires a name",
            )
        })?;
    let forall = call
        .kw_get("forall")
        .and_then(prism_util::as_symbol_or_string);
    let is_property = forall.is_some();
    let cases = call
        .kw_get("cases")
        .and_then(prism_util::as_i64)
        .and_then(|v| u32::try_from(v).ok())
        .unwrap_or(if is_property { 64 } else { 1 });
    Ok(LawSpec {
        name,
        forall,
        cases,
        is_property,
        target_effects: Vec::new(),
        line: line_of(index, source, &call.loc),
    })
}

pub fn propagate_transitive_effects(
    externs: &[ExternFnSpec],
    helpers: &mut [HelperSpec],
    tools_list: &mut [ToolSpec],
    resources: &mut [ResourceSpec],
    prompts: &mut [PromptSpec],
) {
    let mut direct: BTreeMap<String, Vec<Effect>> = BTreeMap::new();
    let mut graph: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for ex in externs {
        direct.insert(format!("ext::{}", ex.name), ex.effects.clone());
    }
    for h in helpers.iter() {
        let key = format!("helper::{}", h.name);
        direct.insert(key.clone(), h.effects.clone());
        let mut callees = BTreeSet::new();
        for ch in &h.body.used_helpers {
            callees.insert(format!("helper::{ch}"));
        }
        for ce in &h.body.used_externs {
            callees.insert(format!("ext::{ce}"));
        }
        graph.insert(key, callees);
    }
    for t in tools_list.iter() {
        let key = format!("tool::{}", t.name);
        direct.insert(key.clone(), t.effects.clone());
        let mut callees = BTreeSet::new();
        for ch in &t.body.used_helpers {
            callees.insert(format!("helper::{ch}"));
        }
        for ce in &t.body.used_externs {
            callees.insert(format!("ext::{ce}"));
        }
        graph.insert(key, callees);
    }
    for r in resources.iter() {
        let key = format!("res::{}", r.name);
        direct.insert(key.clone(), r.effects.clone());
        let mut callees = BTreeSet::new();
        for ch in &r.body.used_helpers {
            callees.insert(format!("helper::{ch}"));
        }
        for ce in &r.body.used_externs {
            callees.insert(format!("ext::{ce}"));
        }
        graph.insert(key, callees);
    }
    for p in prompts.iter() {
        let key = format!("prompt::{}", p.name);
        direct.insert(key.clone(), p.effects.clone());
        let mut callees = BTreeSet::new();
        for m in &p.messages {
            for ch in &m.body.used_helpers {
                callees.insert(format!("helper::{ch}"));
            }
            for ce in &m.body.used_externs {
                callees.insert(format!("ext::{ce}"));
            }
        }
        graph.insert(key, callees);
    }
    let closed = infer_transitive_effects(&direct, &graph);
    for h in helpers.iter_mut() {
        if let Some(effs) = closed.get(&format!("helper::{}", h.name)) {
            h.effects = normalize_effects(effs.iter().copied());
        }
    }
    for t in tools_list.iter_mut() {
        if let Some(effs) = closed.get(&format!("tool::{}", t.name)) {
            t.effects = normalize_effects(effs.iter().copied());
        }
    }
    for r in resources.iter_mut() {
        if let Some(effs) = closed.get(&format!("res::{}", r.name)) {
            r.effects = normalize_effects(effs.iter().copied());
        }
    }
    for p in prompts.iter_mut() {
        if let Some(effs) = closed.get(&format!("prompt::{}", p.name)) {
            p.effects = normalize_effects(effs.iter().copied());
        }
    }
}
