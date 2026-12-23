//! Parser, semantic validator, and call lowerer for declarative `command :name do ... end`.

use crate::ir::CommandSpec;
use crate::reader::body_lower::{LExpr, McpBodyLowerer};
use crate::reader::decl::{bad_loc, bad_suggest, line_of};
use r2r_core::diagnostic::{CompileError, LineIndex};
use r2r_core::domain::{BodyExtCtx, ExtCall};
use r2r_core::prism_util::{self, DslCall};
use r2r_core::reflect::Effect;
use r2r_core::types::{ScalarType, Type};
use std::collections::{BTreeMap, BTreeSet};

pub const COMMAND_OUTPUT_TY: &str = "R2rCommandOutput";
pub const DEFAULT_MAX_STDOUT_BYTES: u64 = 262_144;
pub const DEFAULT_MAX_STDERR_BYTES: u64 = 65_536;
pub const DEFAULT_TIMEOUT_SECS: u64 = 30;
pub const DEFAULT_MAX_TIMEOUT_SECS: u64 = 120;

const KNOWN_DIRECTIVES: &[&str] = &[
    "bin",
    "bin_env",
    "env_clear",
    "pass_env",
    "fixed_env",
    "max_stdout_bytes",
    "max_stderr_bytes",
    "default_timeout_secs",
    "max_timeout_secs",
    "max_concurrent",
];

const KNOWN_CALL_KWARGS: &[&str] = &["cwd", "env", "timeout_secs", "redact", "stdin"];

fn is_valid_command_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    !bytes.is_empty()
        && bytes[0].is_ascii_lowercase()
        && bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'_')
}

/// Parse one `command :name do ... end` declaration and reject duplicate names.
pub fn push_command_call(
    path: &str,
    source: &str,
    index: &LineIndex,
    call: &DslCall<'_>,
    seen: &mut BTreeSet<String>,
    out: &mut Vec<CommandSpec>,
) -> Result<(), CompileError> {
    let spec = parse_command_call(path, source, index, call)?;
    if !seen.insert(spec.name.clone()) {
        return Err(bad_loc(
            path,
            source,
            &call.loc,
            "E-DUP-COMMAND",
            format!("duplicate `command` declaration `{}`", spec.name),
        ));
    }
    out.push(spec);
    Ok(())
}

/// Parse and semantically validate a single `command :name do ... end` block.
pub fn parse_command_call(
    path: &str,
    source: &str,
    index: &LineIndex,
    call: &DslCall<'_>,
) -> Result<CommandSpec, CompileError> {
    if call.pos.len() != 1 || !call.kw.is_empty() {
        return Err(bad_loc(
            path,
            source,
            &call.loc,
            "E-COMMAND",
            "`command` expects a single name symbol (e.g. `command :jj do ... end`)",
        ));
    }
    let name = prism_util::as_symbol_or_string(&call.pos[0]).ok_or_else(|| {
        bad_loc(
            path,
            source,
            &call.pos[0].location(),
            "E-COMMAND",
            "`command` name must be a symbol or string",
        )
    })?;
    if !is_valid_command_name(&name) {
        return Err(bad_loc(
            path,
            source,
            &call.pos[0].location(),
            "E-COMMAND",
            format!(
                "invalid `command` name `{name}`: must match `[a-z][a-z0-9_]*`"
            ),
        ));
    }
    let block = call.block.as_ref().ok_or_else(|| {
        bad_loc(
            path,
            source,
            &call.loc,
            "E-COMMAND",
            format!("`command :{name}` requires a `do ... end` block"),
        )
    })?;
    let children = prism_util::block_children(block, index, path, source)?;

    let mut bin: Option<String> = None;
    let mut bin_env: Option<String> = None;
    let mut env_clear = true;
    let mut pass_env: Vec<String> = Vec::new();
    let mut fixed_env: Vec<(String, String)> = Vec::new();
    let mut max_stdout_bytes = DEFAULT_MAX_STDOUT_BYTES;
    let mut max_stderr_bytes = DEFAULT_MAX_STDERR_BYTES;
    let mut default_timeout_secs = DEFAULT_TIMEOUT_SECS;
    let mut max_timeout_secs = DEFAULT_MAX_TIMEOUT_SECS;
    let mut max_concurrent: Option<usize> = None;

    for d in &children {
        if d.block.is_some() {
            return Err(bad_loc(
                path,
                source,
                &d.loc,
                "E-COMMAND",
                format!("`command :{name}` directive `{}` does not accept a block", d.name),
            ));
        }
        match d.name.as_str() {
            "bin" => bin = Some(parse_non_empty_str_directive(path, source, d, "bin")?),
            "bin_env" => bin_env = Some(parse_non_empty_str_directive(path, source, d, "bin_env")?),
            "env_clear" => {
                if d.pos.len() != 1 || !d.kw.is_empty() {
                    return Err(bad_loc(path, source, &d.loc, "E-COMMAND", "`env_clear` expects a single boolean"));
                }
                env_clear = prism_util::as_bool(&d.pos[0]).ok_or_else(|| {
                    bad_loc(path, source, &d.pos[0].location(), "E-COMMAND", "`env_clear` must be `true` or `false`")
                })?;
            }
            "pass_env" => parse_pass_env_directive(path, source, d, &mut pass_env)?,
            "fixed_env" => parse_fixed_env_directive(path, source, d, &mut fixed_env)?,
            "max_stdout_bytes" => max_stdout_bytes = parse_positive_u64(path, source, d, "max_stdout_bytes")?,
            "max_stderr_bytes" => max_stderr_bytes = parse_positive_u64(path, source, d, "max_stderr_bytes")?,
            "default_timeout_secs" => default_timeout_secs = parse_positive_u64(path, source, d, "default_timeout_secs")?,
            "max_timeout_secs" => max_timeout_secs = parse_positive_u64(path, source, d, "max_timeout_secs")?,
            "max_concurrent" => max_concurrent = Some(parse_positive_u64(path, source, d, "max_concurrent")? as usize),
            other => {
                return Err(bad_suggest(
                    path,
                    source,
                    &d.loc,
                    "E-COMMAND",
                    format!("unknown directive `{other}` inside `command :{name}`"),
                    other,
                    KNOWN_DIRECTIVES.iter().copied(),
                ));
            }
        }
    }

    let bin = bin.ok_or_else(|| {
        bad_loc(
            path,
            source,
            &call.loc,
            "E-COMMAND",
            format!("`command :{name}` requires a non-empty `bin \"...\"` directive"),
        )
    })?;
    if default_timeout_secs > max_timeout_secs {
        return Err(bad_loc(
            path,
            source,
            &call.loc,
            "E-COMMAND",
            format!(
                "`command :{name}`: `default_timeout_secs` ({default_timeout_secs}) must be <= `max_timeout_secs` ({max_timeout_secs})"
            ),
        ));
    }

    Ok(CommandSpec {
        name,
        bin,
        bin_env,
        env_clear,
        pass_env,
        fixed_env,
        max_stdout_bytes,
        max_stderr_bytes,
        default_timeout_secs,
        max_timeout_secs,
        max_concurrent,
        line: line_of(index, source, &call.loc),
    })
}

fn parse_non_empty_str_directive(
    path: &str,
    source: &str,
    d: &DslCall<'_>,
    label: &str,
) -> Result<String, CompileError> {
    if d.pos.len() != 1 || !d.kw.is_empty() {
        return Err(bad_loc(path, source, &d.loc, "E-COMMAND", format!("`{label}` expects a single non-empty string")));
    }
    let val = prism_util::as_string(&d.pos[0]).ok_or_else(|| {
        bad_loc(path, source, &d.pos[0].location(), "E-COMMAND", format!("`{label}` expects a string literal"))
    })?;
    if val.trim().is_empty() {
        return Err(bad_loc(path, source, &d.pos[0].location(), "E-COMMAND", format!("`{label}` must not be empty")));
    }
    Ok(val)
}

fn parse_positive_u64(
    path: &str,
    source: &str,
    d: &DslCall<'_>,
    label: &str,
) -> Result<u64, CompileError> {
    if d.pos.len() != 1 || !d.kw.is_empty() {
        return Err(bad_loc(path, source, &d.loc, "E-COMMAND", format!("`{label}` expects a single positive integer")));
    }
    let n = prism_util::as_i64(&d.pos[0]).ok_or_else(|| {
        bad_loc(path, source, &d.pos[0].location(), "E-COMMAND", format!("`{label}` must be an integer literal"))
    })?;
    if n <= 0 {
        return Err(bad_loc(path, source, &d.pos[0].location(), "E-COMMAND", format!("`{label}` must be > 0, got {n}")));
    }
    Ok(n as u64)
}

fn parse_pass_env_directive(
    path: &str,
    source: &str,
    d: &DslCall<'_>,
    out: &mut Vec<String>,
) -> Result<(), CompileError> {
    if d.pos.len() != 1 || !d.kw.is_empty() {
        return Err(bad_loc(path, source, &d.loc, "E-COMMAND", "`pass_env` expects a single string array (e.g. `pass_env [\"PATH\", \"HOME\"]`)"));
    }
    let arr = d.pos[0].as_array_node().ok_or_else(|| {
        bad_loc(path, source, &d.pos[0].location(), "E-COMMAND", "`pass_env` expects an array of env var names")
    })?;
    for el in arr.elements().iter() {
        let s = prism_util::as_string(&el).ok_or_else(|| {
            bad_loc(path, source, &el.location(), "E-COMMAND", "`pass_env` entries must be string literals")
        })?;
        if s.trim().is_empty() || s.contains('=') || s.contains('\0') {
            return Err(bad_loc(path, source, &el.location(), "E-COMMAND", "`pass_env` entries must be non-empty env var names without '=' or NUL"));
        }
        if !out.contains(&s) {
            out.push(s);
        }
    }
    Ok(())
}

fn upsert_fixed_env(out: &mut Vec<(String, String)>, k: String, v: String) {
    if let Some((_, existing)) = out.iter_mut().find(|(ek, _)| ek == &k) {
        *existing = v;
    } else {
        out.push((k, v));
    }
}

fn parse_fixed_env_directive(
    path: &str,
    source: &str,
    d: &DslCall<'_>,
    out: &mut Vec<(String, String)>,
) -> Result<(), CompileError> {
    if !d.kw.is_empty() && d.pos.is_empty() {
        for (k, kloc, vnode) in &d.kw {
            if k.trim().is_empty() || k.contains('=') || k.contains('\0') {
                return Err(bad_loc(path, source, kloc, "E-COMMAND", "`fixed_env` key must be non-empty without '=' or NUL"));
            }
            let v = prism_util::as_string(vnode).ok_or_else(|| {
                bad_loc(path, source, &vnode.location(), "E-COMMAND", format!("`fixed_env` value for `{k}` must be a string literal"))
            })?;
            if v.contains('\0') {
                return Err(bad_loc(path, source, &vnode.location(), "E-COMMAND", format!("`fixed_env` value for `{k}` must not contain NUL")));
            }
            upsert_fixed_env(out, k.clone(), v);
        }
        return Ok(());
    }
    if d.kw.is_empty() && d.pos.len() == 1 {
        if let Some(hash) = d.pos[0].as_hash_node() {
            for el in hash.elements().iter() {
                let assoc = el.as_assoc_node().ok_or_else(|| {
                    bad_loc(path, source, &el.location(), "E-COMMAND", "`fixed_env` hash entries must be `key => value`")
                })?;
                let k = prism_util::as_symbol_or_string(&assoc.key()).ok_or_else(|| {
                    bad_loc(path, source, &assoc.key().location(), "E-COMMAND", "`fixed_env` key must be a string or symbol")
                })?;
                if k.trim().is_empty() || k.contains('=') || k.contains('\0') {
                    return Err(bad_loc(path, source, &assoc.key().location(), "E-COMMAND", "`fixed_env` key must be non-empty without '=' or NUL"));
                }
                let v = prism_util::as_string(&assoc.value()).ok_or_else(|| {
                    bad_loc(path, source, &assoc.value().location(), "E-COMMAND", format!("`fixed_env` value for `{k}` must be a string literal"))
                })?;
                if v.contains('\0') {
                    return Err(bad_loc(path, source, &assoc.value().location(), "E-COMMAND", format!("`fixed_env` value for `{k}` must not contain NUL")));
                }
                upsert_fixed_env(out, k, v);
            }
            return Ok(());
        }
    }
    if d.kw.is_empty() && d.pos.len() == 2 {
        let k = prism_util::as_symbol_or_string(&d.pos[0]).ok_or_else(|| {
            bad_loc(path, source, &d.pos[0].location(), "E-COMMAND", "`fixed_env` key must be a string or symbol")
        })?;
        if k.trim().is_empty() || k.contains('=') || k.contains('\0') {
            return Err(bad_loc(path, source, &d.pos[0].location(), "E-COMMAND", "`fixed_env` key must be non-empty without '=' or NUL"));
        }
        let v = prism_util::as_string(&d.pos[1]).ok_or_else(|| {
            bad_loc(path, source, &d.pos[1].location(), "E-COMMAND", "`fixed_env` value must be a string literal")
        })?;
        if v.contains('\0') {
            return Err(bad_loc(path, source, &d.pos[1].location(), "E-COMMAND", format!("`fixed_env` value for `{k}` must not contain NUL")));
        }
        upsert_fixed_env(out, k, v);
        return Ok(());
    }
    Err(bad_loc(
        path,
        source,
        &d.loc,
        "E-COMMAND",
        "`fixed_env` expects `\"KEY\" => \"VAL\", ...` pairs",
    ))
}

/// Lower `command(:name, argv, cwd: ..., env: ..., timeout_secs: ..., redact: ...)` inside `McpBodyLowerer`.
pub(super) fn lower_command_call_mcp<'a>(
    lowerer: &mut McpBodyLowerer<'a>,
    call: &ruby_prism::CallNode<'a>,
    raw_args: &[ruby_prism::Node<'a>],
    env: &BTreeMap<String, Type>,
) -> Result<LExpr, CompileError> {
    let loc = call.location();
    if let Some(blk) = call.block() {
        return Err(lowerer.bad(&blk.location(), "E-COMMAND", "`command` does not accept a block"));
    }
    let mut pos: Vec<&ruby_prism::Node<'a>> = Vec::new();
    let mut kws: Vec<(String, ruby_prism::Location<'a>, ruby_prism::Node<'a>)> = Vec::new();
    for node in raw_args {
        if let Some(kwh) = node.as_keyword_hash_node() {
            for el in kwh.elements().iter() {
                let assoc = el.as_assoc_node().ok_or_else(|| {
                    lowerer.bad(&el.location(), "E-COMMAND", "splat keyword arguments are not supported in `command`")
                })?;
                let kname = prism_util::as_symbol_or_string(&assoc.key()).ok_or_else(|| {
                    lowerer.bad(&assoc.key().location(), "E-COMMAND", "keyword argument key must be a symbol or string")
                })?;
                kws.push((kname, assoc.key().location(), assoc.value()));
            }
        } else {
            pos.push(node);
        }
    }
    if pos.len() != 2 {
        return Err(lowerer.bad(
            &loc,
            "E-COMMAND",
            format!("`command` expects 2 positional arguments (`:name, argv`), got {}", pos.len()),
        ));
    }
    let cmd_name = prism_util::as_symbol(pos[0]).ok_or_else(|| {
        lowerer.bad(
            &pos[0].location(),
            "E-COMMAND",
            "`command` first argument must be a symbol literal (e.g. `command(:jj, [\"status\"])`)",
        )
    })?;
    if !lowerer.ctx.commands.iter().any(|c| c.name == cmd_name) {
        let declared = lowerer.ctx.commands.iter().map(|c| c.name.as_str());
        let msg = if lowerer.ctx.commands.is_empty() {
            format!("undeclared command `command(:{cmd_name}, ...)`; no `command` declarations exist in this server")
        } else {
            let names: Vec<&str> = lowerer.ctx.commands.iter().map(|c| c.name.as_str()).collect();
            format!("undeclared command `command(:{cmd_name}, ...)`; declared commands: {}", names.join(", "))
        };
        return Err(bad_suggest(lowerer.ctx.path, lowerer.ctx.source, &pos[0].location(), "E-COMMAND", msg, &cmd_name, declared));
    }

    let str_list_ty = Type::list(Type::string());
    let argv_expr = lowerer.lower_expr(pos[1], env, Some(&str_list_ty))?;
    lowerer.reject_secret_expr(&pos[1].location(), &argv_expr.ty, "command")?;
    if !matches!(&argv_expr.ty, Type::List(inner) if **inner == Type::string()) {
        return Err(lowerer.bad(
            &pos[1].location(),
            "E-COMMAND",
            format!("`command(:{cmd_name}, argv)` expects `Vec<String>` argv, got `{}`", argv_expr.ty.rust_type()),
        ));
    }

    let mut cwd_code = "None".to_string();
    let mut env_code = "&[]".to_string();
    let mut timeout_code = "None".to_string();
    let mut redact_code = "&[]".to_string();
    let mut stdin_code = "None".to_string();
    let mut seen_kw = BTreeSet::new();

    for (k, kloc, vnode) in kws {
        if !seen_kw.insert(k.clone()) {
            return Err(lowerer.bad(&kloc, "E-COMMAND", format!("duplicate keyword argument `{k}:` on `command`")));
        }
        match k.as_str() {
            "cwd" => {
                let e = lowerer.lower_expr(&vnode, env, Some(&Type::string()))?;
                lowerer.reject_secret_expr(&vnode.location(), &e.ty, "command")?;
                cwd_code = match &e.ty {
                    Type::Scalar(ScalarType::String) => format!("Some({})", e.as_str_ref()),
                    Type::Opt(inner) if **inner == Type::string() => format!("{}.as_deref()", e.wrap()),
                    Type::Nil => "None".to_string(),
                    other => return Err(lowerer.bad(&vnode.location(), "E-COMMAND", format!("`cwd:` expects string or optional string, got `{}`", other.rust_type()))),
                };
            }
            "env" => {
                let e = lowerer.lower_expr(&vnode, env, Some(&str_list_ty))?;
                lowerer.reject_secret_expr(&vnode.location(), &e.ty, "command")?;
                if !matches!(&e.ty, Type::List(inner) if **inner == Type::string()) {
                    return Err(lowerer.bad(&vnode.location(), "E-COMMAND", format!("`env:` expects `Vec<String>`, got `{}`", e.ty.rust_type())));
                }
                env_code = format!("&*({})", e.wrap());
            }
            "timeout_secs" => {
                let e = lowerer.lower_expr(&vnode, env, Some(&Type::i64()))?;
                timeout_code = match &e.ty {
                    t if t.is_int() => format!("Some(({}) as i64)", e.wrap()),
                    Type::Opt(inner) if inner.is_int() => format!("{}.map(|__v| __v as i64)", e.wrap()),
                    Type::Nil => "None".to_string(),
                    other => return Err(lowerer.bad(&vnode.location(), "E-COMMAND", format!("`timeout_secs:` expects integer, got `{}`", other.rust_type()))),
                };
            }
            "redact" => {
                let e = lowerer.lower_expr(&vnode, env, Some(&str_list_ty))?;
                lowerer.reject_secret_expr(&vnode.location(), &e.ty, "command")?;
                if !matches!(&e.ty, Type::List(inner) if **inner == Type::string()) {
                    return Err(lowerer.bad(&vnode.location(), "E-COMMAND", format!("`redact:` expects `Vec<String>`, got `{}`", e.ty.rust_type())));
                }
                redact_code = format!("&*({})", e.wrap());
            }
            "stdin" => {
                let e = lowerer.lower_expr(&vnode, env, Some(&Type::string()))?;
                lowerer.reject_secret_expr(&vnode.location(), &e.ty, "command")?;
                stdin_code = match &e.ty {
                    Type::Scalar(ScalarType::String) => format!("Some({})", e.as_str_ref()),
                    Type::Opt(inner) if **inner == Type::string() => format!("{}.as_deref()", e.wrap()),
                    Type::Nil => "None".to_string(),
                    other => return Err(lowerer.bad(&vnode.location(), "E-COMMAND", format!("`stdin:` expects string or optional string, got `{}`", other.rust_type()))),
                };
            }
            other => {
                return Err(bad_suggest(
                    lowerer.ctx.path,
                    lowerer.ctx.source,
                    &kloc,
                    "E-COMMAND",
                    format!("unknown keyword argument `{other}:` on `command`"),
                    other,
                    KNOWN_CALL_KWARGS.iter().copied(),
                ));
            }
        }
    }

    lowerer.uses_async = true;
    lowerer.fallible = true;
    lowerer.effects.push(Effect::Proc);
    let code = format!(
        "commands::run_{cmd_name}(&*({}), {cwd_code}, {env_code}, {timeout_code}, {redact_code}, {stdin_code}).await?",
        argv_expr.wrap()
    );
    Ok(LExpr::new(code, Type::Opaque(COMMAND_OUTPUT_TY.to_string()), true))
}

/// Lower `command(...)` when invoked via `r2r_core::BodyCompiler`'s `BodyExtension` hook.
pub(crate) fn lower_command_call_ext(
    commands: &[CommandSpec],
    ctx: &mut BodyExtCtx<'_>,
    call: &ExtCall<'_>,
) -> Result<(String, Type), CompileError> {
    crate::reader::secret_check::reject_ext_secret_args(ctx, call)?;
    if call.args.len() != 2 {
        return Err(ctx.bad(
            call.byte_start,
            call.byte_end,
            format!("`command` expects 2 positional arguments (`:name, argv`), got {}", call.args.len()),
        ));
    }
    let raw_name = call.args[0].0.trim();
    let unquoted = raw_name
        .strip_suffix(".to_string()")
        .unwrap_or(raw_name)
        .trim_matches('"');
    if !commands.iter().any(|c| c.name == unquoted) {
        let names: Vec<&str> = commands.iter().map(|c| c.name.as_str()).collect();
        return Err(ctx.bad(
            call.byte_start,
            call.byte_end,
            format!("undeclared command `{unquoted}`; declared commands: {}", names.join(", ")),
        ));
    }
    let (argv_code, argv_ty) = &call.args[1];
    if !matches!(argv_ty, Type::List(inner) if **inner == Type::string()) {
        return Err(ctx.bad(call.byte_start, call.byte_end, "`command` argv must be `Vec<String>`"));
    }
    let mut cwd_code = "None".to_string();
    let mut env_code = "&[]".to_string();
    let mut timeout_code = "None".to_string();
    let mut redact_code = "&[]".to_string();
    let mut stdin_code = "None".to_string();
    for (k, vcode, vty) in &call.kw {
        match k.as_str() {
            "cwd" => match vty {
                Type::Scalar(ScalarType::String) => cwd_code = format!("Some(&*({vcode}))"),
                Type::Opt(inner) if **inner == Type::string() => cwd_code = format!("({vcode}).as_deref()"),
                Type::Nil => cwd_code = "None".to_string(),
                _ => return Err(ctx.bad(call.byte_start, call.byte_end, "`cwd:` must be string")),
            },
            "env" => {
                if !matches!(vty, Type::List(inner) if **inner == Type::string()) {
                    return Err(ctx.bad(call.byte_start, call.byte_end, "`env:` must be `Vec<String>`"));
                }
                env_code = format!("&*({vcode})");
            }
            "timeout_secs" => match vty {
                t if t.is_int() => timeout_code = format!("Some(({vcode}) as i64)"),
                Type::Opt(inner) if inner.is_int() => timeout_code = format!("({vcode}).map(|__v| __v as i64)"),
                Type::Nil => timeout_code = "None".to_string(),
                _ => return Err(ctx.bad(call.byte_start, call.byte_end, "`timeout_secs:` must be integer")),
            },
            "redact" => {
                if !matches!(vty, Type::List(inner) if **inner == Type::string()) {
                    return Err(ctx.bad(call.byte_start, call.byte_end, "`redact:` must be `Vec<String>`"));
                }
                redact_code = format!("&*({vcode})");
            }
            "stdin" => match vty {
                Type::Scalar(ScalarType::String) => stdin_code = format!("Some(&*({vcode}))"),
                Type::Opt(inner) if **inner == Type::string() => stdin_code = format!("({vcode}).as_deref()"),
                Type::Nil => stdin_code = "None".to_string(),
                _ => return Err(ctx.bad(call.byte_start, call.byte_end, "`stdin:` must be string")),
            },
            other => return Err(ctx.bad(call.byte_start, call.byte_end, format!("unknown keyword argument `{other}:` on `command`"))),
        }
    }
    ctx.mark_async(format!("calls declared command `command(:{unquoted}, ...)`"));
    ctx.mark_fallible();
    Ok((
        format!("commands::run_{unquoted}(&*({argv_code}), {cwd_code}, {env_code}, {timeout_code}, {redact_code}, {stdin_code}).await?"),
        Type::Opaque(COMMAND_OUTPUT_TY.to_string()),
    ))
}

/// Lower `.status`, `.stdout`, `.stderr`, `.ok?`, `.truncated?` on `R2rCommandOutput`.
pub(crate) fn lower_command_output_method(recv_code: &str, name: &str) -> Option<(String, Type)> {
    match name {
        "status" => Some((format!("{recv_code}.status"), Type::i32())),
        "stdout" => Some((format!("{recv_code}.stdout.clone()"), Type::string())),
        "stderr" => Some((format!("{recv_code}.stderr.clone()"), Type::string())),
        "ok?" => Some((format!("({recv_code}.status == 0)"), Type::bool())),
        "truncated?" => Some((format!("{recv_code}.truncated"), Type::bool())),
        _ => None,
    }
}
