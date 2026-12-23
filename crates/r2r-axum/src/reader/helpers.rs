//! Typed Ruby* `helper` declaration parser, validator, and bare `app/models/` loader.

use crate::ir::AxumIr;
use crate::ir_cp5c::{HelperParamSpec, HelperSpec};
use crate::reader::controllers::is_snake_ident;
use crate::reader::decl::bad_loc;
use r2r_core::body::{BodyCompiler, BodyConfig, HelperSig, LoweredBody};
use r2r_core::diagnostic::{CompileError, Diagnostic, LineIndex, Span};
use r2r_core::domain::NoopExtension;
use r2r_core::prism_util::{self, DslCall};
use r2r_core::types::{helper_rust_ident, ScalarType, SecretKind, Type, RUST_KW};
use r2r_sql::{parse_execute_call, parse_query_call, parse_record_call};
use std::collections::{BTreeMap, BTreeSet};

fn parse_helper_type(sym: &str) -> Option<(ScalarType, Option<SecretKind>, bool)> {
    let (base, optional) = match sym.strip_suffix('?') {
        Some(b) => (b, true),
        None => (sym, false),
    };
    match base {
        "secret_string" | "SecretString" => Some((ScalarType::String, Some(SecretKind::String), optional)),
        "secret_bytes" | "SecretBytes" => Some((ScalarType::String, Some(SecretKind::Bytes), optional)),
        _ => ScalarType::from_dsl(base).map(|ty| (ty, None, optional)),
    }
}

fn is_valid_helper_name(name: &str) -> bool {
    let base = name.strip_suffix('?').unwrap_or(name);
    is_snake_ident(base) && !RUST_KW.contains(&base)
}

fn line_err(path: &str, line: usize, msg: impl Into<String>) -> CompileError {
    let l = line.max(1);
    CompileError::from_diagnostic(Diagnostic::at(
        path,
        Span { line: l, col: 1, end_line: l, end_col: 1 },
        "E-AXUM-HELPER",
        msg,
    ))
}

/// Convert one helper parameter spec into its `r2r_core` `Type`.
pub(crate) fn helper_param_type(p: &HelperParamSpec) -> Type {
    let base = match p.secret { Some(k) => Type::Secret(k), None => Type::Scalar(p.ty) };
    if p.optional { Type::opt(base) } else { base }
}

/// Convert a helper return spec into its `r2r_core` `Type`.
pub(crate) fn helper_return_type(h: &HelperSpec) -> Type {
    let base = match h.return_secret { Some(k) => Type::Secret(k), None => Type::Scalar(h.return_ty) };
    if h.return_optional { Type::opt(base) } else { base }
}

/// Build the `BodyConfig::helpers` signature table for all declared helpers.
pub(crate) fn build_helper_sigs(helpers: &[HelperSpec]) -> BTreeMap<String, HelperSig> {
    helpers
        .iter()
        .map(|h| {
            let args = h.params.iter().map(helper_param_type).collect();
            (h.name.clone(), HelperSig::new(args, helper_return_type(h)))
        })
        .collect()
}

/// Compile one helper body using `r2r_core::body::BodyCompiler`.
pub(crate) fn compile_helper_body(
    path: &str,
    h: &HelperSpec,
    sigs: &BTreeMap<String, HelperSig>,
) -> Result<LoweredBody, CompileError> {
    let params: Vec<(String, Type)> = h
        .params
        .iter()
        .map(|p| (p.name.clone(), helper_param_type(p)))
        .collect();
    let ext = NoopExtension;
    let cfg = BodyConfig::new(path, &h.body_source, &ext)
        .with_params(params)
        .with_expected_return(helper_return_type(h))
        .with_helpers(sigs.clone());
    BodyCompiler::compile_source(cfg)
}

/// Parse `helper :name, args: [...], returns: :type do |p1, p2| ... end`.
pub fn parse_helper_call(
    path: &str,
    source: &str,
    call: &DslCall<'_>,
    index: &LineIndex,
    ir: &mut AxumIr,
) -> Result<(), CompileError> {
    if call.pos.len() != 1 {
        return Err(bad_loc(path, source, &call.loc, "E-AXUM-HELPER", "`helper` requires exactly one name symbol"));
    }
    let name = prism_util::as_symbol_or_string(&call.pos[0])
        .filter(|s| is_valid_helper_name(s))
        .ok_or_else(|| bad_loc(path, source, &call.pos[0].location(), "E-AXUM-HELPER", "`helper` name must be a snake_case non-keyword symbol"))?;
    let rust_id = helper_rust_ident(&name);
    if ir.cp5c.helpers.iter().any(|h| h.name == name || helper_rust_ident(&h.name) == rust_id) {
        return Err(bad_loc(path, source, &call.loc, "E-AXUM-HELPER", format!("duplicate `helper :{name}` declaration")));
    }
    let mut arg_types: Vec<(ScalarType, Option<SecretKind>, bool)> = Vec::new();
    let mut return_spec: Option<(ScalarType, Option<SecretKind>, bool)> = None;
    for (k, kloc, v) in &call.kw {
        match k.as_str() {
            "args" => {
                let arr = v.as_array_node().ok_or_else(|| {
                    bad_loc(path, source, &v.location(), "E-AXUM-HELPER", "`helper` `args:` must be an array of type symbols")
                })?;
                for elem in arr.elements().iter() {
                    let sym = prism_util::as_symbol_or_string(&elem).ok_or_else(|| {
                        bad_loc(path, source, &elem.location(), "E-AXUM-HELPER", "`helper` `args:` entries must be type symbols")
                    })?;
                    let parsed = parse_helper_type(&sym).ok_or_else(|| {
                        bad_loc(path, source, &elem.location(), "E-AXUM-HELPER", format!("unsupported `helper` argument type `:{sym}`"))
                    })?;
                    arg_types.push(parsed);
                }
            }
            "returns" => {
                let sym = prism_util::as_symbol_or_string(v).ok_or_else(|| {
                    bad_loc(path, source, &v.location(), "E-AXUM-HELPER", "`helper` `returns:` must be a type symbol")
                })?;
                let parsed = parse_helper_type(&sym).ok_or_else(|| {
                    bad_loc(path, source, &v.location(), "E-AXUM-HELPER", format!("unsupported `helper` return type `:{sym}`"))
                })?;
                return_spec = Some(parsed);
            }
            other => {
                return Err(bad_loc(path, source, kloc, "E-AXUM-HELPER", format!("unknown `helper` keyword `{other}:`")));
            }
        }
    }
    let (return_ty, return_secret, return_optional) = return_spec.ok_or_else(|| {
        bad_loc(path, source, &call.loc, "E-AXUM-HELPER", format!("`helper :{name}` requires `returns: :type`"))
    })?;
    let block = call.block.as_ref().ok_or_else(|| {
        bad_loc(path, source, &call.loc, "E-AXUM-HELPER", format!("`helper :{name}` requires a `do |...| ... end` block"))
    })?;
    let mut param_names: Vec<String> = Vec::new();
    let mut seen_params: BTreeSet<String> = BTreeSet::new();
    if let Some(bparams) = block.parameters().and_then(|p| p.as_block_parameters_node()).and_then(|bp| bp.parameters()) {
        if !bparams.optionals().is_empty() || !bparams.posts().is_empty() || !bparams.keywords().is_empty() || bparams.rest().is_some() || bparams.keyword_rest().is_some() || bparams.block().is_some() {
            return Err(bad_loc(path, source, &bparams.location(), "E-AXUM-HELPER", format!("`helper :{name}` accepts only plain positional block parameters")));
        }
        for req in bparams.requireds().iter() {
            let rp = req.as_required_parameter_node().ok_or_else(|| {
                bad_loc(path, source, &req.location(), "E-AXUM-HELPER", format!("`helper :{name}` accepts only plain parameter names"))
            })?;
            let pname = String::from_utf8_lossy(rp.name().as_slice()).into_owned();
            if !is_snake_ident(&pname) || RUST_KW.contains(&pname.as_str()) || !seen_params.insert(pname.clone()) {
                return Err(bad_loc(path, source, &req.location(), "E-AXUM-HELPER", format!("invalid or duplicate parameter `{pname}` on `helper :{name}`")));
            }
            param_names.push(pname);
        }
    }
    if param_names.len() != arg_types.len() {
        return Err(bad_loc(
            path,
            source,
            &call.loc,
            "E-AXUM-HELPER",
            format!("`helper :{name}` declares {} `args:` types but block takes {} parameter(s)", arg_types.len(), param_names.len()),
        ));
    }
    let body_node = block.body().ok_or_else(|| {
        bad_loc(path, source, &call.loc, "E-AXUM-HELPER", format!("`helper :{name}` requires a non-empty body"))
    })?;
    let (bs, be) = prism_util::loc_byte_range(source, &body_node.location());
    let body_source = source.get(bs..be).unwrap_or("").trim().to_string();
    if body_source.is_empty() {
        return Err(bad_loc(path, source, &call.loc, "E-AXUM-HELPER", format!("`helper :{name}` requires a non-empty body")));
    }
    let params = param_names
        .into_iter()
        .zip(arg_types)
        .map(|(pname, (ty, secret, optional))| HelperParamSpec { name: pname, ty, secret, optional })
        .collect();
    let line = prism_util::node_span(index, source, &call.loc).line;
    ir.cp5c.helpers.push(HelperSpec { name, params, return_ty, return_secret, return_optional, body_source, line });
    Ok(())
}

/// Semantically compile and validate all declared helpers in any declaration order.
pub fn validate_helpers(path: &str, ir: &AxumIr) -> Result<(), CompileError> {
    if ir.cp5c.helpers.is_empty() {
        return Ok(());
    }
    let sigs = build_helper_sigs(&ir.cp5c.helpers);
    for h in &ir.cp5c.helpers {
        let lowered = compile_helper_body(path, h, &sigs).map_err(|err| {
            line_err(path, h.line, format!("`helper :{}` failed to compile: {err}", h.name))
        })?;
        if lowered.uses_async {
            return Err(line_err(path, h.line, format!("`helper :{}` cannot be async", h.name)));
        }
        if lowered.fallible {
            return Err(line_err(path, h.line, format!("`helper :{}` cannot be fallible", h.name)));
        }
    }
    Ok(())
}

/// Load a bare `app/models/**/*.rbst` file that starts directly with `model`, `concern`,
/// `expr`, `record`, `query`, `execute`, `helper`, or `serializer` without a `fragment` wrapper.
pub fn try_load_bare_model_file(
    frag_path: &str,
    frag_src: &str,
    top_raw: &[ruby_prism::CallNode<'_>],
    index: &LineIndex,
    ir: &mut AxumIr,
) -> Result<bool, CompileError> {
    let norm = frag_path.replace('\\', "/");
    if !norm.contains("/app/models/") && !norm.starts_with("app/models/") {
        return Ok(false);
    }
    let Some(first) = top_raw.first() else {
        return Ok(false);
    };
    let Ok(first_name) = std::str::from_utf8(first.name().as_slice()) else {
        return Ok(false);
    };
    if !matches!(first_name, "model" | "concern" | "expr" | "record" | "query" | "execute" | "helper" | "serializer") {
        return Ok(false);
    }
    for raw in top_raw {
        let call = DslCall::from_call(raw, index, frag_path, frag_src)?;
        match call.name.as_str() {
            "model" | "serializer" | "concern" | "expr" => {
                crate::reader::model_ext::parse_top_decl(frag_path, frag_src, &call, index, &mut ir.sql)?;
            }
            "record" => ir.sql.records.push(parse_record_call(frag_path, frag_src, &call, index)?),
            "query" => ir.sql.queries.push(parse_query_call(frag_path, frag_src, &call, index)?),
            "execute" => ir.sql.executes.push(parse_execute_call(frag_path, frag_src, &call, index)?),
            "helper" => parse_helper_call(frag_path, frag_src, &call, index, ir)?,
            other => {
                return Err(bad_loc(
                    frag_path,
                    frag_src,
                    &call.loc,
                    "E-AXUM-DSL",
                    format!("unexpected declaration `{other}` inside bare `app/models/` file"),
                ));
            }
        }
    }
    Ok(true)
}
