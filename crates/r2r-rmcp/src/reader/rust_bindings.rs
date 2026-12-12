use crate::ir::{CrateSpec, ExternFnSpec, RustFileSpec};
use crate::reader::decl::{
    bad_loc, line_of, parse_effects_kw, parse_rust_fn_from, parse_string_array,
    parse_type_list_node, parse_type_node, TypeLookup,
};
use crate::reader::fragments::{resolve_contained_file, validate_rel_path};
use r2r_core::diagnostic::{CompileError, LineIndex};
use r2r_core::effects::normalize_effects;
use r2r_core::prism_util::{self, DslCall};
use r2r_core::reflect::Effect;
use r2r_core::types::Type;
use std::path::Path;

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
