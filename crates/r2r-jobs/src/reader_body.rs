//! Rails/ActiveJob-style job body parsing (`args:` hashes and `perform` blocks).

use crate::ir::JobArgSpec;
use crate::reader::{diag_loc, is_snake_ident, parse_arg_list, parse_arg_type_diag};
use r2r_core::diagnostic::{CompileError, LineIndex};
use r2r_core::prism_util::{self, DslCall};
use r2r_core::types::RUST_KW;
use std::collections::BTreeSet;

/// Argument declarations plus the extracted executable body of one `job` call.
pub(crate) struct JobBody {
    pub args: Vec<JobArgSpec>,
    pub body_source: Option<String>,
    pub body_params: Vec<String>,
}

impl JobBody {
    fn new(args: Vec<JobArgSpec>, body_source: Option<String>, body_params: Vec<String>) -> Self {
        Self { args, body_source, body_params }
    }

    fn arg_names(args: &[JobArgSpec]) -> Vec<String> {
        args.iter().map(|a| a.name.clone()).collect()
    }
}

fn parse_args_hash(
    path: &str,
    source: &str,
    node: &ruby_prism::Node<'_>,
    owner: &str,
    index: &LineIndex,
) -> Result<Vec<JobArgSpec>, CompileError> {
    let Some(hash) = node.as_hash_node() else {
        return Err(diag_loc(
            path, source, index, &node.location(), "E-JOBS-ARGS",
            format!("`args:` on {owner} must be a `{{ name: :type }}` hash literal"),
        ));
    };
    let mut args = Vec::new();
    let mut seen = BTreeSet::new();
    for elem in hash.elements().iter() {
        let Some(assoc) = elem.as_assoc_node() else {
            return Err(diag_loc(
                path, source, index, &elem.location(), "E-JOBS-ARGS",
                format!("splat or unexpected entries are not supported in `args:` on {owner}"),
            ));
        };
        let name = prism_util::as_symbol_or_string(&assoc.key()).ok_or_else(|| {
            diag_loc(
                path, source, index, &assoc.key().location(), "E-JOBS-ARGS",
                format!("`args:` key on {owner} must be a snake_case name"),
            )
        })?;
        if !is_snake_ident(&name) || RUST_KW.contains(&name.as_str()) {
            return Err(diag_loc(
                path, source, index, &assoc.key().location(), "E-JOBS-ARGS",
                format!("invalid `args:` key `{name}` on {owner}: must be snake_case and not a Rust keyword"),
            ));
        }
        if !seen.insert(name.clone()) {
            return Err(diag_loc(
                path, source, index, &assoc.key().location(), "E-JOBS-ARGS",
                format!("duplicate `args:` key `{name}` on {owner}"),
            ));
        }
        let ty_name = prism_util::as_symbol_or_string(&assoc.value()).ok_or_else(|| {
            diag_loc(
                path, source, index, &assoc.value().location(), "E-JOBS-ARG-TYPE",
                format!("`args:` value for `{name}` on {owner} must be a type symbol"),
            )
        })?;
        let ty = parse_arg_type_diag(path, source, index, &assoc.value().location(), &ty_name, &format!("`{name}` on {owner}"))?;
        let line = prism_util::node_token_span(index, source, &assoc.location()).line;
        args.push(JobArgSpec { name, ty, line });
    }
    Ok(args)
}

fn block_param_names(
    path: &str,
    source: &str,
    block: &ruby_prism::BlockNode<'_>,
    owner: &str,
    index: &LineIndex,
) -> Result<Vec<String>, CompileError> {
    let Some(pnode) = block.parameters() else { return Ok(Vec::new()); };
    let Some(bp) = pnode.as_block_parameters_node() else {
        return Err(diag_loc(
            path, source, index, &pnode.location(), "E-JOBS-ARGS",
            format!("invalid block parameters on {owner}"),
        ));
    };
    let Some(plist) = bp.parameters() else { return Ok(Vec::new()); };
    if !plist.optionals().is_empty()
        || plist.rest().is_some()
        || !plist.posts().is_empty()
        || !plist.keywords().is_empty()
        || plist.keyword_rest().is_some()
        || plist.block().is_some()
    {
        return Err(diag_loc(
            path, source, index, &pnode.location(), "E-JOBS-ARGS",
            format!("only plain positional block parameters are supported on {owner}"),
        ));
    }
    let mut out = Vec::new();
    for req in plist.requireds().iter() {
        let Some(rp) = req.as_required_parameter_node() else {
            return Err(diag_loc(
                path, source, index, &req.location(), "E-JOBS-ARGS",
                format!("only plain positional block parameters are supported on {owner}"),
            ));
        };
        out.push(String::from_utf8_lossy(rp.name().as_slice()).into_owned());
    }
    Ok(out)
}

fn block_body_source(source: &str, block: &ruby_prism::BlockNode<'_>) -> String {
    block
        .body()
        .map(|b| {
            let (start, end) = prism_util::loc_byte_range(source, &b.location());
            source.get(start..end).unwrap_or("").trim().to_string()
        })
        .unwrap_or_default()
}

fn validate_block_params(
    path: &str,
    source: &str,
    index: &LineIndex,
    params: &[String],
    args: &[JobArgSpec],
    owner: &str,
    call_loc: &ruby_prism::Location<'_>,
) -> Result<(), CompileError> {
    let declared: BTreeSet<&str> = args.iter().map(|a| a.name.as_str()).collect();
    let mut seen = BTreeSet::new();
    for param in params {
        if !seen.insert(param.as_str()) {
            return Err(diag_loc(
                path, source, index, call_loc, "E-JOBS-ARGS",
                format!("duplicate block parameter `{param}` on {owner}"),
            ));
        }
        if !declared.contains(param.as_str()) {
            return Err(diag_loc(
                path, source, index, call_loc, "E-JOBS-ARGS",
                format!("block parameter `{param}` on {owner} has no matching `args:` key"),
            ));
        }
    }
    Ok(())
}

fn arg_decls(
    path: &str,
    source: &str,
    owner: &str,
    calls: &[ruby_prism::CallNode<'_>],
    index: &LineIndex,
) -> Result<Vec<JobArgSpec>, CompileError> {
    let dsls = calls
        .iter()
        .map(|c| DslCall::from_call(c, index, path, source))
        .collect::<Result<Vec<_>, _>>()?;
    parse_arg_list(path, source, owner, &dsls, index)
}

/// Parse the block of a `job` call into argument declarations plus its executable body.
pub(crate) fn parse_job_body(
    path: &str,
    source: &str,
    owner: &str,
    call: &DslCall<'_>,
    index: &LineIndex,
) -> Result<JobBody, CompileError> {
    let kw_args = call.kw_get("args");
    let Some(blk) = call.block.as_ref() else {
        let Some(node) = kw_args else {
            return Ok(JobBody::new(Vec::new(), None, Vec::new()));
        };
        let args = parse_args_hash(path, source, &node, owner, index)?;
        let body_params = JobBody::arg_names(&args);
        return Ok(JobBody::new(args, None, body_params));
    };
    let params = block_param_names(path, source, blk, owner, index)?;
    let raw_body = block_body_source(source, blk);
    let mut arg_calls: Vec<ruby_prism::CallNode<'_>> = Vec::new();
    let mut perform: Option<ruby_prism::CallNode<'_>> = None;
    let mut has_other = false;
    if let Some(body) = blk.body() {
        if let Some(stmts) = body.as_statements_node() {
            for node in stmts.body().iter() {
                match node.as_call_node() {
                    Some(node) if node.receiver().is_none() => {
                        let name = String::from_utf8_lossy(node.name().as_slice()).into_owned();
                        match name.as_str() {
                            "arg" => arg_calls.push(node),
                            "perform" => {
                                if perform.is_some() {
                                    return Err(diag_loc(
                                        path, source, index, &node.location(), "E-JOBS-BODY",
                                        format!("duplicate `perform` block on {owner}"),
                                    ));
                                }
                                if node.block().is_none() {
                                    return Err(diag_loc(
                                        path, source, index, &node.location(), "E-JOBS-BODY",
                                        format!("`perform` on {owner} requires a `do ... end` block"),
                                    ));
                                }
                                perform = Some(node);
                            }
                            _ => has_other = true,
                        }
                    }
                    _ => has_other = true,
                }
            }
        } else {
            has_other = true;
        }
    }
    let call_loc = &call.loc;
    if let Some(perf) = perform {
        if kw_args.is_some() {
            return Err(diag_loc(
                path, source, index, call_loc, "E-JOBS-ARGS",
                format!("cannot combine `args:` with `perform` on {owner}"),
            ));
        }
        if !params.is_empty() {
            return Err(diag_loc(
                path, source, index, call_loc, "E-JOBS-BODY",
                format!("`perform` on {owner} does not accept block parameters"),
            ));
        }
        if has_other {
            return Err(diag_loc(
                path, source, index, call_loc, "E-JOBS-BODY",
                format!("unexpected statement alongside `perform` on {owner}"),
            ));
        }
        let args = arg_decls(path, source, owner, &arg_calls, index)?;
        let body_source = perf
            .block()
            .and_then(|b| b.as_block_node())
            .map(|b| block_body_source(source, &b))
            .filter(|s| !s.is_empty());
        let body_params = JobBody::arg_names(&args);
        return Ok(JobBody::new(args, body_source, body_params));
    }
    if let Some(node) = kw_args {
        if !arg_calls.is_empty() {
            return Err(diag_loc(
                path, source, index, call_loc, "E-JOBS-ARGS",
                format!("cannot combine `args:` with `arg` statements on {owner}"),
            ));
        }
        let args = parse_args_hash(path, source, &node, owner, index)?;
        validate_block_params(path, source, index, &params, &args, owner, call_loc)?;
        let body_params = if params.is_empty() { JobBody::arg_names(&args) } else { params };
        let body_source = if raw_body.is_empty() { None } else { Some(raw_body) };
        return Ok(JobBody::new(args, body_source, body_params));
    }
    if !params.is_empty() {
        return Err(diag_loc(
            path, source, index, call_loc, "E-JOBS-ARGS",
            format!("block parameters on {owner} require an `args:` hash"),
        ));
    }
    if has_other {
        if !arg_calls.is_empty() {
            return Err(diag_loc(
                path, source, index, call_loc, "E-JOBS-ARGS",
                format!("cannot mix `arg` declarations with an executable body on {owner}"),
            ));
        }
        return Ok(JobBody::new(Vec::new(), Some(raw_body), Vec::new()));
    }
    let args = arg_decls(path, source, owner, &arg_calls, index)?;
    Ok(JobBody::new(args, None, Vec::new()))
}
