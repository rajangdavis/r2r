//! Effect-tracked generic HTTP client, HTML DOM walker, and regex helper builtins
//! plus `src/http_client.rs` emission hooks delegating to `r2r-hyper`.

use crate::schema::CliIr;
use r2r_core::diagnostic::CompileError;
use r2r_core::domain::{BodyExtCtx, ExtCall};
use r2r_core::r2r_zero::EffectMask;
use r2r_core::types::{ScalarType, Type};
use std::collections::BTreeSet;

/// Lowered HTTP/HTML/Regex builtin expression plus inferred effect mask.
pub(crate) struct LoweredHttpClient {
    pub code: String,
    pub ty: Type,
    pub effects: EffectMask,
}

/// Returns `true` when `name` is one of the generic HTTP/HTML/Regex builtins.
pub(crate) fn handles_bare_call(name: &str) -> bool {
    matches!(
        name,
        "http_request" | "http_multipart" | "html_dom_nodes" | "regex_replace_all"
    )
}

fn is_string_type(ty: &Type) -> bool {
    *ty == Type::string() || matches!(ty, Type::Enum { scalar: ScalarType::String, .. })
}

fn is_int_type(ty: &Type) -> bool {
    matches!(ty, Type::Scalar(ScalarType::I64 | ScalarType::I32) | Type::IntLit)
}

fn check_arity(ctx: &BodyExtCtx<'_>, call: &ExtCall<'_>, want: usize) -> Result<(), CompileError> {
    if call.args.len() != want {
        let noun = if want == 1 { "argument" } else { "arguments" };
        return Err(ctx.bad(
            call.byte_start,
            call.byte_end,
            format!("`{}` expects {want} {noun}, got {}", call.name, call.args.len()),
        ));
    }
    Ok(())
}

fn expect_string<'a>(ctx: &BodyExtCtx<'_>, call: &'a ExtCall<'_>, idx: usize) -> Result<&'a str, CompileError> {
    let (code, ty) = &call.args[idx];
    if !is_string_type(ty) {
        return Err(ctx.bad(
            call.byte_start,
            call.byte_end,
            format!("`{}` arg {} expects `:string`, got `{}`", call.name, idx + 1, ty.rust_type()),
        ));
    }
    Ok(code.as_str())
}

fn expect_int<'a>(ctx: &BodyExtCtx<'_>, call: &'a ExtCall<'_>, idx: usize) -> Result<&'a str, CompileError> {
    let (code, ty) = &call.args[idx];
    if !is_int_type(ty) {
        return Err(ctx.bad(
            call.byte_start,
            call.byte_end,
            format!("`{}` arg {} expects `:i64`, got `{}`", call.name, idx + 1, ty.rust_type()),
        ));
    }
    Ok(code.as_str())
}

/// Lower `http_request`, `http_multipart`, `html_dom_nodes`, or `regex_replace_all`.
pub(crate) fn lower_bare_call(
    ctx: &mut BodyExtCtx<'_>,
    call: &ExtCall<'_>,
    allow_net: bool,
) -> Result<Option<LoweredHttpClient>, CompileError> {
    if !handles_bare_call(call.name) {
        return Ok(None);
    }
    if !call.kw.is_empty() {
        return Err(ctx.bad(
            call.byte_start,
            call.byte_end,
            format!("`{}` does not accept keyword arguments", call.name),
        ));
    }
    match call.name {
        "http_request" => {
            if !allow_net {
                return Err(ctx.bad(
                    call.byte_start,
                    call.byte_end,
                    "`http_request` is not allowed inside `law` bodies".to_string(),
                ));
            }
            check_arity(ctx, call, 5)?;
            let m = expect_string(ctx, call, 0)?;
            let u = expect_string(ctx, call, 1)?;
            let h = expect_string(ctx, call, 2)?;
            let b = expect_string(ctx, call, 3)?;
            let t = expect_int(ctx, call, 4)?;
            ctx.mark_fallible();
            Ok(Some(LoweredHttpClient {
                code: format!("http_client::http_request(&({m}), &({u}), &({h}), &({b}), ({t}) as i64)?"),
                ty: Type::string(),
                effects: EffectMask::IO.union(EffectMask::FALLIBLE),
            }))
        }
        "http_multipart" => {
            if !allow_net {
                return Err(ctx.bad(
                    call.byte_start,
                    call.byte_end,
                    "`http_multipart` is not allowed inside `law` bodies".to_string(),
                ));
            }
            check_arity(ctx, call, 6)?;
            let m = expect_string(ctx, call, 0)?;
            let u = expect_string(ctx, call, 1)?;
            let h = expect_string(ctx, call, 2)?;
            let bd = expect_string(ctx, call, 3)?;
            let p = expect_string(ctx, call, 4)?;
            let t = expect_int(ctx, call, 5)?;
            ctx.mark_fallible();
            Ok(Some(LoweredHttpClient {
                code: format!("http_client::http_multipart(&({m}), &({u}), &({h}), &({bd}), &({p}), ({t}) as i64)?"),
                ty: Type::string(),
                effects: EffectMask::IO.union(EffectMask::FALLIBLE),
            }))
        }
        "html_dom_nodes" => {
            check_arity(ctx, call, 1)?;
            let html = expect_string(ctx, call, 0)?;
            ctx.mark_fallible();
            Ok(Some(LoweredHttpClient {
                code: format!("http_client::html_dom_nodes(&({html}))?"),
                ty: Type::string(),
                effects: EffectMask::FALLIBLE,
            }))
        }
        "regex_replace_all" => {
            check_arity(ctx, call, 3)?;
            let text = expect_string(ctx, call, 0)?;
            let pat = expect_string(ctx, call, 1)?;
            let rep = expect_string(ctx, call, 2)?;
            ctx.mark_fallible();
            Ok(Some(LoweredHttpClient {
                code: format!("http_client::regex_replace_all(&({text}), &({pat}), &({rep}))?"),
                ty: Type::string(),
                effects: EffectMask::FALLIBLE,
            }))
        }
        _ => Ok(None),
    }
}

/// Emit `src/http_client.rs` when `ir` uses any generic HTTP/HTML/Regex primitive.
pub fn emit_http_client_rs(ir: &CliIr) -> Option<String> {
    ir.uses_http_client.then(r2r_hyper::emit_http_client_rs)
}

/// Append HTTP client Cargo dependencies to `deps` without duplicating `ir.crates` or existing entries.
pub fn append_cargo_deps(ir: &CliIr, deps: &mut Vec<String>) {
    if !ir.uses_http_client {
        return;
    }
    let mut existing: BTreeSet<String> = ir.crates.iter().map(|c| c.name.clone()).collect();
    for line in deps.iter() {
        if let Some((name, _)) = line.split_once('=') {
            existing.insert(name.trim().to_string());
        }
    }
    for (name, spec) in r2r_hyper::cargo_http_client_deps() {
        if existing.insert(name.to_string()) {
            deps.push(format!("{name} = {spec}"));
        }
    }
}
