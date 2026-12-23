use crate::ir::{
    HelperSpec, LoweredSnippet, ParamsSpec, PromptMessageSpec, PromptSpec, ResourceSpec,
    ToolAnnotations, ToolSpec,
};
use crate::ir_auth::McpAuthSpec;
use crate::reader::auth::parse_tool_auth_guard;
use crate::reader::body_ext::{block_param_names, lower_mcp_block, unwrap_body_block, LowerCtx};
use crate::reader::decl::{
    bad_loc, bad_suggest, line_of, parse_effects_kw, parse_string_array, parse_type_list_node,
    parse_type_node, TypeLookup,
};
use r2r_core::diagnostic::{CompileError, LineIndex};
use r2r_core::effects::normalize_effects;
use r2r_core::prism_util::{self, DslCall};
use r2r_core::types::Type;
use std::collections::BTreeMap;

pub fn parse_helper_call(
    path: &str,
    source: &str,
    index: &LineIndex,
    call: &DslCall<'_>,
    lookup: &TypeLookup<'_>,
    lctx: &LowerCtx<'_>,
) -> Result<HelperSpec, CompileError> {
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
                "`helper` requires a name",
            )
        })?;
    let arg_types = match call.kw_get("args") {
        Some(n) => parse_type_list_node(path, source, n, lookup)?,
        None => Vec::new(),
    };
    let return_ty = match call.kw_get("returns") {
        Some(n) => parse_type_node(path, source, n, lookup)?.1,
        None => Type::string(),
    };
    let declared_effects = parse_effects_kw(path, source, call)?;
    let Some(ref block) = call.block else {
        return Err(bad_loc(
            path,
            source,
            &call.loc,
            "E-SYNTAX",
            format!("`helper :{name}` requires a `do |...| ... end` block"),
        ));
    };
    let mut param_names = block_param_names(block);
    if param_names.len() != arg_types.len() {
        if param_names.is_empty() {
            param_names = (0..arg_types.len()).map(|i| format!("arg{i}")).collect();
        } else {
            return Err(bad_loc(
                path,
                source,
                &block.location(),
                "E-HELPER",
                format!(
                    "helper `{name}` declares {} arg type(s) but block takes {} parameter(s)",
                    arg_types.len(),
                    param_names.len()
                ),
            ));
        }
    }
    let params: Vec<(String, Type)> = param_names
        .iter()
        .cloned()
        .zip(arg_types.iter().cloned())
        .collect();
    let body = lower_mcp_block(lctx, block, params, Some(return_ty.clone()))?;
    let mut all_effs = body.inferred_effects.clone();
    if let Some(ref decl) = declared_effects {
        all_effs.extend(decl.iter().copied());
    }
    Ok(HelperSpec {
        name,
        param_names,
        arg_types,
        return_ty,
        declared_effects,
        effects: normalize_effects(all_effs),
        body,
        line: line_of(index, source, &call.loc),
    })
}

pub fn parse_tool_call(
    path: &str,
    source: &str,
    index: &LineIndex,
    call: &DslCall<'_>,
    params_map: &BTreeMap<String, &ParamsSpec>,
    lookup: &TypeLookup<'_>,
    lctx: &LowerCtx<'_>,
    auth: Option<&McpAuthSpec>,
    pack_ctx: (Option<&str>, bool),
) -> Result<ToolSpec, CompileError> {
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
                "`tool` requires a name",
            )
        })?;
    let description = call
        .kw_get("description")
        .and_then(prism_util::as_string)
        .unwrap_or_default();
    let title = call.kw_get("title").and_then(prism_util::as_string);
    let params = match call.kw_entry("params") {
        None => None,
        Some((kloc, vnode)) => {
            let pname = prism_util::as_symbol_or_string(vnode).ok_or_else(|| {
                bad_loc(
                    path,
                    source,
                    kloc,
                    "E-SYNTAX",
                    "`params:` must be a symbol or string",
                )
            })?;
            if !params_map.contains_key(&pname) {
                return Err(bad_suggest(
                    path,
                    source,
                    &vnode.location(),
                    "E-UNKNOWN-PARAMS",
                    format!("tool `{name}` references unknown params type `{pname}`"),
                    &pname,
                    params_map.keys().map(String::as_str),
                ));
            }
            Some(pname)
        }
    };
    let output = match call.kw_entry("output") {
        None => None,
        Some((kloc, vnode)) => {
            let oname = prism_util::as_symbol_or_string(vnode).ok_or_else(|| {
                bad_loc(
                    path,
                    source,
                    kloc,
                    "E-SYNTAX",
                    "`output:` must be a symbol or string",
                )
            })?;
            if !params_map.contains_key(&oname) {
                return Err(bad_suggest(
                    path,
                    source,
                    &vnode.location(),
                    "E-UNKNOWN-PARAMS",
                    format!("tool `{name}` references unknown output type `{oname}`"),
                    &oname,
                    params_map.keys().map(String::as_str),
                ));
            }
            Some(oname)
        }
    };
    let returns = match call.kw_get("returns") {
        Some(n) => parse_type_node(path, source, n, lookup)?.1,
        None => Type::string(),
    };
    crate::reader::secret_check::validate_tool_secret_return(path, source, call, &returns, output.as_deref(), params_map)?;
    let annotations = ToolAnnotations {
        read_only: call.kw_get("read_only").and_then(prism_util::as_bool),
        destructive: call.kw_get("destructive").and_then(prism_util::as_bool),
        idempotent: call.kw_get("idempotent").and_then(prism_util::as_bool),
        open_world: call.kw_get("open_world").and_then(prism_util::as_bool),
    };
    let task = call
        .kw_get("task")
        .and_then(prism_util::as_bool)
        .unwrap_or(false);
    let task_ttl_ms = parse_optional_u64_kw(path, source, call, "task_ttl_ms")?;
    let task_poll_ms = parse_optional_u64_kw(path, source, call, "task_poll_ms")?;
    let (pack, auth_guard) = parse_tool_auth_guard(path, source, call, &name, auth, pack_ctx.0, pack_ctx.1)?;
    let declared_effects = parse_effects_kw(path, source, call)?;

    let body = match &call.block {
        None => LoweredSnippet::default(),
        Some(outer) => {
            let target_block = unwrap_body_block(outer);
            let active = target_block.as_ref().unwrap_or(outer);
            let env_params = resolve_block_params(active, params.as_deref(), params_map);
            lower_mcp_block(lctx, active, env_params, Some(returns.clone()))?
        }
    };

    let uses_elicit = body.uses_elicit;
    let mut all_effs = body.inferred_effects.clone();
    if let Some(ref decl) = declared_effects {
        all_effs.extend(decl.iter().copied());
    }

    Ok(ToolSpec {
        name,
        title,
        description,
        params,
        output,
        returns,
        annotations,
        task,
        task_ttl_ms,
        task_poll_ms,
        uses_elicit,
        pack,
        auth_guard,
        declared_effects,
        effects: normalize_effects(all_effs),
        body,
        line: line_of(index, source, &call.loc),
    })
}

pub fn parse_resource_call(
    path: &str,
    source: &str,
    index: &LineIndex,
    call: &DslCall<'_>,
    params_map: &BTreeMap<String, &ParamsSpec>,
    lctx: &LowerCtx<'_>,
) -> Result<ResourceSpec, CompileError> {
    let first = call
        .pos
        .first()
        .and_then(prism_util::as_symbol_or_string)
        .ok_or_else(|| {
            bad_loc(
                path,
                source,
                &call.loc,
                "E-SYNTAX",
                format!("`{}` requires a name or URI argument", call.name),
            )
        })?;
    let (name, uri) = if let Some(uri_kw) = call
        .kw_get("uri")
        .or_else(|| call.kw_get("uri_template"))
        .and_then(prism_util::as_string)
    {
        (first, uri_kw)
    } else {
        let name_kw = call
            .kw_get("name")
            .and_then(prism_util::as_symbol_or_string)
            .unwrap_or_else(|| sanitize_resource_name(&first));
        (name_kw, first)
    };
    let uri_vars = extract_rfc6570_vars(&uri);
    let is_template = call.name == "resource_template" || !uri_vars.is_empty();
    let params = match call.kw_entry("params") {
        None => None,
        Some((kloc, vnode)) => {
            let pname = prism_util::as_symbol_or_string(vnode).ok_or_else(|| {
                bad_loc(
                    path,
                    source,
                    kloc,
                    "E-SYNTAX",
                    "`params:` must be a symbol or string",
                )
            })?;
            if !params_map.contains_key(&pname) {
                return Err(bad_suggest(
                    path,
                    source,
                    &vnode.location(),
                    "E-UNKNOWN-PARAMS",
                    format!(
                        "resource `{name}` references unknown params type `{pname}`"
                    ),
                    &pname,
                    params_map.keys().map(String::as_str),
                ));
            }
            Some(pname)
        }
    };
    let title = call.kw_get("title").and_then(prism_util::as_string);
    let description = call.kw_get("description").and_then(prism_util::as_string);
    let mime_type = call.kw_get("mime_type").and_then(prism_util::as_string);
    let audience = match call.kw_get("audience") {
        Some(n) => parse_string_array(path, source, n)?,
        None => Vec::new(),
    };
    let declared_effects = parse_effects_kw(path, source, call)?;

    let body = match &call.block {
        None => LoweredSnippet::default(),
        Some(outer) => {
            let target_block = unwrap_body_block(outer);
            let active = target_block.as_ref().unwrap_or(outer);
            let env_params = resolve_block_params(active, params.as_deref(), params_map);
            lower_mcp_block(lctx, active, env_params, Some(Type::string()))?
        }
    };

    let mut all_effs = body.inferred_effects.clone();
    if let Some(ref decl) = declared_effects {
        all_effs.extend(decl.iter().copied());
    }

    Ok(ResourceSpec {
        name,
        uri,
        is_template,
        params,
        uri_vars,
        title,
        description,
        mime_type,
        audience,
        declared_effects,
        effects: normalize_effects(all_effs),
        body,
        line: line_of(index, source, &call.loc),
    })
}

pub fn parse_prompt_call(
    path: &str,
    source: &str,
    index: &LineIndex,
    call: &DslCall<'_>,
    params_map: &BTreeMap<String, &ParamsSpec>,
    lctx: &LowerCtx<'_>,
) -> Result<PromptSpec, CompileError> {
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
                "`prompt` requires a name",
            )
        })?;
    let title = call.kw_get("title").and_then(prism_util::as_string);
    let description = call.kw_get("description").and_then(prism_util::as_string);
    let params = match call.kw_entry("params") {
        None => None,
        Some((kloc, vnode)) => {
            let pname = prism_util::as_symbol_or_string(vnode).ok_or_else(|| {
                bad_loc(
                    path,
                    source,
                    kloc,
                    "E-SYNTAX",
                    "`params:` must be a symbol or string",
                )
            })?;
            if !params_map.contains_key(&pname) {
                return Err(bad_suggest(
                    path,
                    source,
                    &vnode.location(),
                    "E-UNKNOWN-PARAMS",
                    format!("prompt `{name}` references unknown params type `{pname}`"),
                    &pname,
                    params_map.keys().map(String::as_str),
                ));
            }
            Some(pname)
        }
    };
    let declared_effects = parse_effects_kw(path, source, call)?;

    let mut messages = Vec::new();
    let mut all_effs = Vec::new();
    if let Some(ref block) = call.block {
        if let Ok(children) = prism_util::block_children(block, index, path, source) {
            let has_messages = children.iter().any(|c| c.name == "message");
            if has_messages {
                for child in &children {
                    if child.name != "message" {
                        return Err(bad_loc(
                            path,
                            source,
                            &child.loc,
                            "E-SYNTAX",
                            format!(
                                "unexpected `{}` inside `prompt :{name}`; expected `message`",
                                child.name
                            ),
                        ));
                    }
                    let role = child
                        .pos
                        .first()
                        .and_then(prism_util::as_symbol_or_string)
                        .unwrap_or_else(|| "user".to_string());
                    let msg_body = match &child.block {
                        None => LoweredSnippet::default(),
                        Some(mblk) => {
                            let env_params =
                                resolve_block_params(mblk, params.as_deref(), params_map);
                            lower_mcp_block(lctx, mblk, env_params, Some(Type::string()))?
                        }
                    };
                    all_effs.extend(msg_body.inferred_effects.iter().copied());
                    messages.push(PromptMessageSpec {
                        role,
                        body: msg_body,
                        line: line_of(index, source, &child.loc),
                    });
                }
            } else {
                let target_block = unwrap_body_block(block);
                let active = target_block.as_ref().unwrap_or(block);
                let env_params = resolve_block_params(active, params.as_deref(), params_map);
                let msg_body = lower_mcp_block(lctx, active, env_params, Some(Type::string()))?;
                all_effs.extend(msg_body.inferred_effects.iter().copied());
                messages.push(PromptMessageSpec {
                    role: "user".to_string(),
                    body: msg_body,
                    line: line_of(index, source, &call.loc),
                });
            }
        } else {
            let env_params = resolve_block_params(block, params.as_deref(), params_map);
            let msg_body = lower_mcp_block(lctx, block, env_params, Some(Type::string()))?;
            all_effs.extend(msg_body.inferred_effects.iter().copied());
            messages.push(PromptMessageSpec {
                role: "user".to_string(),
                body: msg_body,
                line: line_of(index, source, &call.loc),
            });
        }
    }

    if let Some(ref decl) = declared_effects {
        all_effs.extend(decl.iter().copied());
    }

    Ok(PromptSpec {
        name,
        title,
        description,
        params,
        declared_effects,
        effects: normalize_effects(all_effs),
        messages,
        line: line_of(index, source, &call.loc),
    })
}

/// Extract RFC 6570 template variable names (path and query expressions) in order.
pub fn extract_rfc6570_vars(uri: &str) -> Vec<String> {
    let mut vars = Vec::new();
    let mut rest = uri;
    while let Some(open) = rest.find('{') {
        let after = &rest[open + 1..];
        let Some(close) = after.find('}') else {
            break;
        };
        let expr = &after[..close];
        let trimmed = expr.trim_start_matches(['+', '#', '.', '/', ';', '?', '&']);
        for part in trimmed.split(',') {
            let name = part
                .trim()
                .trim_end_matches('*')
                .split(':')
                .next()
                .unwrap_or("")
                .trim();
            if !name.is_empty() && !vars.iter().any(|v| v == name) {
                vars.push(name.to_string());
            }
        }
        rest = &after[close + 1..];
    }
    vars
}

fn parse_optional_u64_kw(
    path: &str,
    source: &str,
    call: &DslCall<'_>,
    kw: &str,
) -> Result<Option<u64>, CompileError> {
    let Some((kloc, vnode)) = call.kw_entry(kw) else {
        return Ok(None);
    };
    let val = prism_util::as_i64(vnode).ok_or_else(|| {
        bad_loc(
            path,
            source,
            &vnode.location(),
            "E-SYNTAX",
            format!("`{kw}:` must be a non-negative integer"),
        )
    })?;
    u64::try_from(val).map(Some).map_err(|_| {
        bad_loc(
            path,
            source,
            kloc,
            "E-SYNTAX",
            format!("`{kw}:` must be a non-negative integer"),
        )
    })
}

fn resolve_block_params(
    block: &ruby_prism::BlockNode<'_>,
    params_name: Option<&str>,
    params_map: &BTreeMap<String, &ParamsSpec>,
) -> Vec<(String, Type)> {
    let block_names = block_param_names(block);
    let Some(spec) = params_name.and_then(|n| params_map.get(n)) else {
        return block_names
            .into_iter()
            .map(|n| (n, Type::string()))
            .collect();
    };
    if block_names.is_empty() {
        return spec
            .fields
            .iter()
            .map(|f| {
                let ty = if f.optional && !f.ty.is_opt() {
                    Type::opt(f.ty.clone())
                } else {
                    f.ty.clone()
                };
                (f.name.clone(), ty)
            })
            .collect();
    }
    block_names
        .into_iter()
        .map(|bname| {
            let ty = spec
                .fields
                .iter()
                .find(|f| f.name == bname)
                .map(|f| {
                    if f.optional && !f.ty.is_opt() {
                        Type::opt(f.ty.clone())
                    } else {
                        f.ty.clone()
                    }
                })
                .unwrap_or_else(Type::string);
            (bname, ty)
        })
        .collect()
}

fn sanitize_resource_name(uri: &str) -> String {
    let cleaned: String = uri
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c.to_ascii_lowercase()
            } else {
                '_'
            }
        })
        .collect();
    let trimmed = cleaned.trim_matches('_');
    if trimmed.is_empty() {
        "resource".to_string()
    } else {
        trimmed.to_string()
    }
}
