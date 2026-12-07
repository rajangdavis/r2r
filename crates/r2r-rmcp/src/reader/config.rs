use crate::ir::{
    CrateSpec, EnvSpec, ExternFnSpec, HelperSpec, LawSpec, PromptSpec, ResourceSpec, RustFileSpec,
    SetOptions, TlsProfile, ToolSpec, TransportSpec,
};
use crate::reader::decl::{
    bad_loc, bad_suggest, line_of, node_literal_to_string, parse_effects_kw, parse_rust_fn_from,
    parse_string_array, parse_type_list_node, parse_type_node, TypeLookup,
};
use crate::reader::fragments::{resolve_contained_file, validate_rel_path};
use r2r_core::diagnostic::{CompileError, LineIndex};
use r2r_core::effects::{infer_transitive_effects, normalize_effects};
use r2r_core::prism_util::{self, DslCall};
use r2r_core::reflect::Effect;
use r2r_core::types::Type;
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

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

pub fn parse_rust_fn_call(
    path: &str,
    source: &str,
    index: &LineIndex,
    call: &DslCall<'_>,
    lookup: &TypeLookup<'_>,
) -> Result<ExternFnSpec, CompileError> {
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
                "`rust_fn` requires a name",
            )
        })?;
    let from_module = match call.kw_get("from") {
        Some(n) => Some(parse_rust_fn_from(path, source, n)?),
        None => None,
    };
    let arg_types = match call.kw_get("args") {
        Some(n) => parse_type_list_node(path, source, n, lookup)?,
        None => Vec::new(),
    };
    let return_ty = match call.kw_get("returns") {
        Some(n) => parse_type_node(path, source, n, lookup)?.1,
        None => Type::string(),
    };
    let fallible = call
        .kw_get("fallible")
        .and_then(prism_util::as_bool)
        .unwrap_or(false);
    let is_async = call
        .kw_get("async")
        .and_then(prism_util::as_bool)
        .unwrap_or(false);
    let mut effects = parse_effects_kw(path, source, call)?.unwrap_or_default();
    effects.push(Effect::Extern);
    if fallible {
        effects.push(Effect::Fallible);
    }
    if is_async {
        effects.push(Effect::Async);
    }
    Ok(ExternFnSpec {
        name,
        from_module,
        arg_types,
        return_ty,
        fallible,
        is_async,
        effects: normalize_effects(effects),
        line: line_of(index, source, &call.loc),
    })
}

pub fn parse_rust_crate_call(
    path: &str,
    source: &str,
    index: &LineIndex,
    call: &DslCall<'_>,
) -> Result<CrateSpec, CompileError> {
    let name = call
        .pos
        .first()
        .and_then(prism_util::as_string)
        .ok_or_else(|| {
            bad_loc(
                path,
                source,
                &call.loc,
                "E-SYNTAX",
                "`rust_crate` requires a crate name string",
            )
        })?;
    let crate_path = call.kw_get("path").and_then(prism_util::as_string);
    let version = call
        .pos
        .get(1)
        .and_then(prism_util::as_string)
        .or_else(|| call.kw_get("version").and_then(prism_util::as_string))
        .unwrap_or_else(|| {
            if crate_path.is_some() {
                String::new()
            } else {
                "*".to_string()
            }
        });
    let features = match call.kw_get("features") {
        Some(n) => parse_string_array(path, source, n)?,
        None => Vec::new(),
    };
    Ok(CrateSpec {
        name,
        version,
        features,
        path: crate_path,
        line: line_of(index, source, &call.loc),
    })
}

pub fn parse_rust_file_call(
    path: &str,
    source: &str,
    index: &LineIndex,
    call: &DslCall<'_>,
    app_root: Option<&Path>,
) -> Result<RustFileSpec, CompileError> {
    let file_path = call
        .pos
        .first()
        .and_then(prism_util::as_string)
        .ok_or_else(|| {
            bad_loc(
                path,
                source,
                &call.loc,
                "E-SYNTAX",
                "`rust_file` requires a path string",
            )
        })?;
    let module_name = call
        .kw_get("as")
        .and_then(prism_util::as_symbol_or_string)
        .unwrap_or_else(|| {
            file_path
                .rsplit('/')
                .next()
                .unwrap_or("ext")
                .trim_end_matches(".rs")
                .to_string()
        });
    validate_rel_path(path, &file_path, "E-RMCP-RUST-FILE", "`rust_file`")?;
    let loaded_source = if let Some(root) = app_root {
        let (full, _) = resolve_contained_file(
            root,
            path,
            &file_path,
            "E-RMCP-RUST-FILE",
            "`rust_file`",
        )?;
        let content = std::fs::read_to_string(&full).map_err(|e| {
            bad_loc(
                path,
                source,
                &call.loc,
                "E-RMCP-RUST-FILE",
                format!("failed to read `rust_file` `{file_path}`: {e}"),
            )
        })?;
        Some(content)
    } else {
        None
    };
    Ok(RustFileSpec {
        path: file_path,
        module_name,
        source: loaded_source,
        line: line_of(index, source, &call.loc),
    })
}

pub fn parse_transport_call(
    path: &str,
    source: &str,
    call: &DslCall<'_>,
) -> Result<TransportSpec, CompileError> {
    let kind = call
        .pos
        .first()
        .and_then(prism_util::as_symbol_or_string)
        .ok_or_else(|| {
            bad_loc(
                path,
                source,
                &call.loc,
                "E-SYNTAX",
                "`transport` requires `:stdio` or `:http`",
            )
        })?;
    match kind.as_str() {
        "stdio" => Ok(TransportSpec::Stdio),
        "http" => {
            let bind = call.kw_get("bind").and_then(prism_util::as_string);
            let host = call
                .kw_get("host")
                .and_then(prism_util::as_string)
                .or_else(|| bind.clone())
                .unwrap_or_else(|| "127.0.0.1".to_string());
            let (port, port_setting) = match call.kw_get("port") {
                None => (8080u16, None),
                Some(n) => {
                    if let Some(p) = prism_util::as_i64(n) {
                        let p16 = u16::try_from(p).map_err(|_| {
                            bad_loc(
                                path,
                                source,
                                &n.location(),
                                "E-TRANSPORT",
                                "port must be in 0..=65535",
                            )
                        })?;
                        (p16, None)
                    } else if let Some(c) = n.as_call_node() {
                        let cname = String::from_utf8_lossy(c.name().as_slice());
                        if cname == "setting" {
                            let sname = c
                                .arguments()
                                .and_then(|a| a.arguments().iter().next())
                                .and_then(|arg| prism_util::as_symbol_or_string(&arg))
                                .ok_or_else(|| {
                                    bad_loc(
                                        path,
                                        source,
                                        &n.location(),
                                        "E-TRANSPORT",
                                        "`setting(...)` requires a symbol name",
                                    )
                                })?;
                            (8080u16, Some(sname))
                        } else {
                            return Err(bad_loc(
                                path,
                                source,
                                &n.location(),
                                "E-TRANSPORT",
                                "invalid `port:` expression",
                            ));
                        }
                    } else {
                        return Err(bad_loc(
                            path,
                            source,
                            &n.location(),
                            "E-TRANSPORT",
                            "`port:` must be an integer or `setting(:name)`",
                        ));
                    }
                }
            };
            let http_path = call
                .kw_get("path")
                .and_then(prism_util::as_string)
                .unwrap_or_else(|| "/mcp".to_string());
            let auth_setting = call
                .kw_get("auth_setting")
                .and_then(prism_util::as_symbol_or_string);
            let allowed_hosts = match call.kw_get("allowed_hosts") {
                Some(n) => parse_string_array(path, source, n)?,
                None => Vec::new(),
            };
            let explicit_tls = call
                .kw_get("tls")
                .and_then(prism_util::as_bool)
                .unwrap_or(false);
            let tls_profile = if explicit_tls {
                TlsProfile::RustlsStandard
            } else {
                TlsProfile::None
            };
            Ok(TransportSpec::Http {
                host,
                bind,
                port,
                port_setting,
                path: http_path,
                auth_setting,
                allowed_hosts,
                tls_profile,
            })
        }
        other => Err(bad_suggest(
            path,
            source,
            &call.pos[0].location(),
            "E-TRANSPORT",
            format!(
                "unsupported transport `{other}`; expected `:stdio` or `:http`"
            ),
            other,
            ["stdio", "http"],
        )),
    }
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
        ("rust", "none") => options.pure_dsl = true,
        ("rust", "allow") => options.pure_dsl = false,
        ("fips", "strict") => options.fips_strict = true,
        ("fips", "off") => options.fips_strict = false,
        ("pqc", "strict") => options.pqc_strict = true,
        ("pqc", "off") => options.pqc_strict = false,
        ("rust" | "fips" | "pqc", _) => {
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

/// Validate `transport :http` references to `port: setting(:...)` and `auth_setting: :...`.
pub fn validate_transport_settings(
    path: &str,
    source: &str,
    loc: &ruby_prism::Location<'_>,
    transport: &TransportSpec,
    settings: &BTreeMap<String, EnvSpec>,
) -> Result<(), CompileError> {
    let TransportSpec::Http { port_setting, auth_setting, .. } = transport else {
        return Ok(());
    };
    if let Some(ref ps) = port_setting {
        let Some(spec) = settings.get(ps) else {
            return Err(bad_suggest(path, source, loc, "E-RMCP-UNKNOWN-SETTING",
                format!("`transport :http` references undeclared `port: setting(:{ps})`"),
                ps, settings.keys().map(String::as_str)));
        };
        if !matches!(spec.ty, Type::Scalar(r2r_core::types::ScalarType::I64 | r2r_core::types::ScalarType::I32)) {
            return Err(bad_loc(path, source, loc, "E-RMCP-INVALID-SETTING",
                format!("`transport :http` `port: setting(:{ps})` must have integer type `:i64` or `:i32`, found `{:?}`", spec.ty)));
        }
    }
    if let Some(ref auth) = auth_setting {
        let Some(spec) = settings.get(auth) else {
            return Err(bad_suggest(path, source, loc, "E-RMCP-UNKNOWN-SETTING",
                format!("`transport :http` references undeclared `auth_setting: :{auth}`"),
                auth, settings.keys().map(String::as_str)));
        };
        if spec.ty != Type::string() || spec.optional {
            return Err(bad_loc(path, source, loc, "E-RMCP-INVALID-SETTING",
                format!("`transport :http` `auth_setting: :{auth}` must be a required `:string` setting")));
        }
    }
    Ok(())
}
