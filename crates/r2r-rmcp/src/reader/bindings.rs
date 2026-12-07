use crate::ir::{BindingFnSpec, BindingSpec, CrateSpec};
use crate::reader::decl::{bad_loc, line_of, parse_string_array};
use crate::reader::fragments::resolve_contained_file;
use r2r_core::diagnostic::{CompileError, Diagnostic, LineIndex, Span};
use r2r_core::prism_util::{self, DslCall, ParsedFile};
use r2r_core::types::Type;
use std::path::Path;

fn diag_at_start(path: &str, code: &str, msg: impl Into<String>) -> Diagnostic {
    Diagnostic::at(
        path,
        Span {
            line: 1,
            col: 1,
            end_line: 1,
            end_col: 1,
        },
        code,
        msg,
    )
}

/// Validate a binding identifier (`use_bindings :name`) against traversal characters.
pub fn validate_binding_name(diag_path: &str, name: &str) -> Result<(), CompileError> {
    if name.is_empty()
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_')
    {
        return Err(CompileError::from_diagnostic(diag_at_start(
            diag_path,
            "E-RMCP-BINDING",
            format!("invalid binding name `{name}`; expected ASCII identifier"),
        )));
    }
    Ok(())
}

/// Load and parse `<app_root>/bindings/<name>.rb` natively via Prism.
pub fn load_binding(
    app_root: &Path,
    diag_path: &str,
    name: &str,
) -> Result<BindingSpec, CompileError> {
    validate_binding_name(diag_path, name)?;
    let rel = format!("bindings/{name}.rb");
    let (full, _) =
        resolve_contained_file(app_root, diag_path, &rel, "E-RMCP-BINDING", "binding")?;
    let src = std::fs::read_to_string(&full).map_err(|e| {
        CompileError::from_diagnostic(diag_at_start(
            diag_path,
            "E-RMCP-BINDING",
            format!("failed to read binding `{rel}`: {e}"),
        ))
    })?;
    let bind_path = full.to_string_lossy().into_owned();
    parse_binding_source(name, &bind_path, &src)
}

/// Parse a binding Ruby module source string into a `BindingSpec`.
pub fn parse_binding_source(
    name: &str,
    path: &str,
    source: &str,
) -> Result<BindingSpec, CompileError> {
    let parsed = ParsedFile::parse(path, source)?;
    let Some(program) = parsed.result().node().as_program_node() else {
        return Err(CompileError::from_diagnostic(diag_at_start(
            path,
            "E-RMCP-BINDING",
            "binding file has no program node",
        )));
    };
    let mut mod_node = None;
    for stmt in program.statements().body().iter() {
        if let Some(m) = stmt.as_module_node() {
            mod_node = Some(m);
            break;
        }
    }
    let Some(module) = mod_node else {
        return Err(CompileError::from_diagnostic(diag_at_start(
            path,
            "E-RMCP-BINDING",
            format!("binding `{name}` must declare a top-level `module ModuleName`"),
        )));
    };
    let module_name = String::from_utf8_lossy(module.name().as_slice()).into_owned();

    let mut crates = Vec::new();
    let mut opaque_types = Vec::new();
    let mut fns = Vec::new();

    let mut pending_rust: Option<String> = None;
    let mut pending_async = false;
    let mut pending_fallible = false;
    let mut pending_sig: Option<(Vec<(String, Type)>, Type)> = None;

    if let Some(stmts) = module.body().and_then(|b| b.as_statements_node()) {
        for stmt in stmts.body().iter() {
            if let Some(cls) = stmt.as_class_node() {
                let cls_name = String::from_utf8_lossy(cls.name().as_slice()).into_owned();
                if let Some(rust_ty) = extract_opaque_type_rust(&cls, &parsed.index, path, source) {
                    opaque_types.push((format!("{module_name}::{cls_name}"), rust_ty));
                }
                continue;
            }
            if let Some(call) = stmt.as_call_node() {
                if call.receiver().is_some() {
                    continue;
                }
                let cname = String::from_utf8_lossy(call.name().as_slice()).into_owned();
                match cname.as_str() {
                    "crate" => {
                        let dsl = DslCall::from_call(&call, &parsed.index, path, source)?;
                        crates.push(parse_binding_crate(path, source, &parsed.index, &dsl)?);
                    }
                    "rust" => {
                        let dsl = DslCall::from_call(&call, &parsed.index, path, source)?;
                        let expr = dsl
                            .pos
                            .first()
                            .and_then(prism_util::as_string)
                            .ok_or_else(|| {
                                bad_loc(
                                    path,
                                    source,
                                    &dsl.loc,
                                    "E-RMCP-BINDING",
                                    "`rust` in binding requires a Rust expression string",
                                )
                            })?;
                        pending_rust = Some(expr);
                        pending_async = dsl
                            .kw_get("async")
                            .and_then(prism_util::as_bool)
                            .unwrap_or(false);
                        pending_fallible = dsl
                            .kw_get("fallible")
                            .and_then(prism_util::as_bool)
                            .unwrap_or(false);
                    }
                    "sig" => {
                        if let Some(blk) = call.block().and_then(|b| b.as_block_node()) {
                            pending_sig = Some(parse_sig_block(path, source, &blk)?);
                        }
                    }
                    _ => {}
                }
                continue;
            }
            if let Some(def) = stmt.as_def_node() {
                let is_self_def = def
                    .receiver()
                    .is_some_and(|r| r.as_self_node().is_some());
                if !is_self_def {
                    continue;
                }
                let fn_name = String::from_utf8_lossy(def.name().as_slice()).into_owned();
                let mut param_names = Vec::new();
                if let Some(plist) = def.parameters() {
                    for req in plist.requireds().iter() {
                        if let Some(p) = req.as_required_parameter_node() {
                            param_names.push(
                                String::from_utf8_lossy(p.name().as_slice()).into_owned(),
                            );
                        }
                    }
                }
                let (arg_types, return_ty) = if let Some((sig_params, ret)) = pending_sig.take() {
                    let arg_tys = param_names
                        .iter()
                        .map(|pname| {
                            sig_params
                                .iter()
                                .find(|(n, _)| n == pname)
                                .map(|(_, t)| t.clone())
                                .unwrap_or_else(Type::string)
                        })
                        .collect();
                    (arg_tys, ret)
                } else {
                    (vec![Type::string(); param_names.len()], Type::string())
                };
                fns.push(BindingFnSpec {
                    name: fn_name,
                    param_names,
                    arg_types,
                    return_ty,
                    rust_expr: pending_rust.take(),
                    is_async: std::mem::take(&mut pending_async),
                    fallible: std::mem::take(&mut pending_fallible),
                    line: line_of(&parsed.index, source, &def.location()),
                });
            }
        }
    }

    Ok(BindingSpec {
        name: name.to_string(),
        module_name,
        path: path.to_string(),
        crates,
        opaque_types,
        fns,
    })
}

fn parse_binding_crate(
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
                "E-RMCP-BINDING",
                "`crate` requires a crate name string",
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

fn extract_opaque_type_rust(
    cls: &ruby_prism::ClassNode<'_>,
    index: &LineIndex,
    path: &str,
    source: &str,
) -> Option<String> {
    let stmts = cls.body()?.as_statements_node()?;
    for stmt in stmts.body().iter() {
        let Some(call) = stmt.as_call_node() else {
            continue;
        };
        if call.receiver().is_none() && call.name().as_slice() == b"type_rust" {
            if let Ok(dsl) = DslCall::from_call(&call, index, path, source) {
                if let Some(s) = dsl.pos.first().and_then(prism_util::as_string) {
                    return Some(s);
                }
            }
        }
    }
    None
}

fn parse_sig_block(
    path: &str,
    source: &str,
    block: &ruby_prism::BlockNode<'_>,
) -> Result<(Vec<(String, Type)>, Type), CompileError> {
    let Some(stmts) = block.body().and_then(|b| b.as_statements_node()) else {
        return Ok((Vec::new(), Type::string()));
    };
    let Some(first) = stmts.body().iter().next() else {
        return Ok((Vec::new(), Type::string()));
    };
    let Some(ret_call) = first.as_call_node() else {
        return Err(bad_loc(
            path,
            source,
            &first.location(),
            "E-RMCP-BINDING",
            "expected `params(...).returns(...)` or `returns(...)` inside `sig`",
        ));
    };
    let mut params = Vec::new();
    let mut ret_ty = Type::string();

    if ret_call.name().as_slice() == b"returns" {
        if let Some(args) = ret_call.arguments() {
            if let Some(arg) = args.arguments().iter().next() {
                ret_ty = parse_sorbet_type(path, source, &arg)?;
            }
        }
        if let Some(recv) = ret_call.receiver().and_then(|r| r.as_call_node()) {
            if recv.name().as_slice() == b"params" {
                params = parse_sig_params(path, source, &recv)?;
            }
        }
    } else if ret_call.name().as_slice() == b"void" {
        ret_ty = Type::Unit;
        if let Some(recv) = ret_call.receiver().and_then(|r| r.as_call_node()) {
            if recv.name().as_slice() == b"params" {
                params = parse_sig_params(path, source, &recv)?;
            }
        }
    }
    Ok((params, ret_ty))
}

fn parse_sig_params(
    path: &str,
    source: &str,
    call: &ruby_prism::CallNode<'_>,
) -> Result<Vec<(String, Type)>, CompileError> {
    let mut out = Vec::new();
    let Some(args) = call.arguments() else {
        return Ok(out);
    };
    for arg in args.arguments().iter() {
        let Some(kwh) = arg.as_keyword_hash_node() else {
            continue;
        };
        for el in kwh.elements().iter() {
            let Some(assoc) = el.as_assoc_node() else {
                continue;
            };
            let Some(kname) = prism_util::as_symbol_or_string(&assoc.key()) else {
                continue;
            };
            let ty = parse_sorbet_type(path, source, &assoc.value())?;
            out.push((kname, ty));
        }
    }
    Ok(out)
}

fn parse_sorbet_type(
    path: &str,
    source: &str,
    node: &ruby_prism::Node<'_>,
) -> Result<Type, CompileError> {
    if let Some(cr) = node.as_constant_read_node() {
        let name = String::from_utf8_lossy(cr.name().as_slice());
        return Ok(match name.as_ref() {
            "String" => Type::string(),
            "I64" | "Integer" => Type::i64(),
            "I32" => Type::i32(),
            "F64" | "Float" => Type::f64(),
            other => Type::Opaque(other.to_string()),
        });
    }
    if let Some(cp) = node.as_constant_path_node() {
        let raw = String::from_utf8_lossy(cp.location().as_slice()).into_owned();
        if raw == "T::Boolean" {
            return Ok(Type::bool());
        }
        return Ok(Type::Opaque(raw));
    }
    if let Some(call) = node.as_call_node() {
        let cname = String::from_utf8_lossy(call.name().as_slice());
        if cname == "nilable" {
            let inner = call
                .arguments()
                .and_then(|a| a.arguments().iter().next())
                .ok_or_else(|| {
                    bad_loc(
                        path,
                        source,
                        &call.location(),
                        "E-RMCP-BINDING",
                        "`T.nilable(...)` requires an inner type",
                    )
                })?;
            return Ok(Type::opt(parse_sorbet_type(path, source, &inner)?));
        }
        if cname == "[]" {
            if let Some(recv) = call.receiver() {
                let rtxt = String::from_utf8_lossy(recv.location().as_slice());
                let arg_nodes: Vec<_> = call
                    .arguments()
                    .map(|a| a.arguments().iter().collect())
                    .unwrap_or_default();
                if rtxt == "T::Array" {
                    if let Some(elem) = arg_nodes.first() {
                        return Ok(Type::list(parse_sorbet_type(path, source, elem)?));
                    }
                } else if rtxt == "T::Hash" && arg_nodes.len() == 2 {
                    return Ok(Type::map(parse_sorbet_type(path, source, &arg_nodes[1])?));
                }
            }
        }
    }
    Err(bad_loc(
        path,
        source,
        &node.location(),
        "E-RMCP-BINDING",
        "unsupported Sorbet type expression in binding `sig`",
    ))
}
