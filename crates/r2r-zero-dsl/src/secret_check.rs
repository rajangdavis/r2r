use crate::body::{body_err_code, parse_i128_node, ZeroBodyCtx};
use crate::ir::{ZeroCoreIr, ZeroParam, ZeroType};
use r2r_core::effects::mask_to_effects;
use r2r_core::prism_util::{DslCall, ParsedFile};
use r2r_core::r2r_zero::{propagate_masks_slice, EffectMask};
use r2r_core::reflect::Effect;
use r2r_core::{CompileError, Diagnostic, Span};
use std::collections::{BTreeMap, HashMap};

#[derive(Debug, Clone, Default)]
pub(crate) struct VarInfo {
    pub(crate) state_ty: Option<String>,
    pub(crate) is_secret: bool,
    pub(crate) bytes_len: Option<usize>,
}

pub(crate) type BodyEnv = BTreeMap<String, VarInfo>;

pub(crate) struct ReflectedEffects {
    pub(crate) steps: Vec<Vec<Effect>>,
    pub(crate) fns: Vec<Vec<Effect>>,
    pub(crate) laws: Vec<Vec<Effect>>,
}

pub(crate) fn type_bytes_info(ty: &ZeroType) -> (bool, Option<usize>) {
    match ty {
        ZeroType::SecretBytes(n) => (true, Some(*n)),
        ZeroType::Bytes(n) => (false, Some(*n)),
        ZeroType::Array(inner, n) if matches!(inner.as_ref(), ZeroType::U8) => (false, Some(*n)),
        _ => (false, None),
    }
}

pub(crate) fn sig_effect_mask(params: &[ZeroParam], returns: Option<&ZeroType>) -> u16 {
    let has_secret = params.iter().any(|p| p.ty.contains_secret())
        || returns.is_some_and(ZeroType::contains_secret);
    if has_secret { EffectMask::SECRET.bits() } else { 0 }
}

pub(crate) fn ir_contains_secret(ir: &ZeroCoreIr) -> bool {
    ir.uses_secret
        || ir.consts.iter().any(|c| c.ty.contains_secret())
        || ir.states.iter().any(|s| s.fields.iter().any(|f| f.ty.contains_secret()))
        || ir.steps.iter().any(|s| {
            s.params.iter().any(|p| p.ty.contains_secret())
                || s.returns.as_ref().is_some_and(ZeroType::contains_secret)
        })
        || ir.fns.iter().any(|f| {
            f.params.iter().any(|p| p.ty.contains_secret())
                || f.returns.as_ref().is_some_and(ZeroType::contains_secret)
        })
        || ir.laws.iter().any(|l| l.forall.iter().any(|f| f.ty.contains_secret()))
}

pub(crate) fn parse_secret_bytes_kw(
    parsed: &ParsedFile<'_>,
    call: &DslCall<'_>,
) -> Option<Result<ZeroType, CompileError>> {
    let node = call.kw_get("secret_bytes")?;
    Some(parse_len_node(parsed, node, "`secret_bytes:`"))
}

pub(crate) fn parse_secret_bytes_type_node(
    parsed: &ParsedFile<'_>,
    node: &ruby_prism::Node<'_>,
    raw: Option<&str>,
) -> Option<Result<ZeroType, CompileError>> {
    if let Some(s) = raw {
        if let Some(rest) = s.strip_prefix("secret_bytes") {
            if let Ok(n) = rest.parse::<usize>() {
                if (1..=4096).contains(&n) {
                    return Some(Ok(ZeroType::SecretBytes(n)));
                }
                return Some(Err(CompileError::from_diagnostic(Diagnostic::at(
                    &parsed.path,
                    parsed.span(&node.location()),
                    "E-ZERO-BAD-BOUNDS",
                    "secret_bytes length must be in 1..=4096",
                ))));
            }
        }
    }
    let call = node.as_call_node()?;
    if call.receiver().is_some() {
        return None;
    }
    if call.name().as_slice() != b"SecretBytes" {
        return None;
    }
    let args: Vec<_> = call
        .arguments()
        .map(|a| a.arguments().iter().collect())
        .unwrap_or_default();
    if args.len() != 1 {
        return Some(Err(CompileError::from_diagnostic(Diagnostic::at(
            &parsed.path,
            parsed.span(&call.location()),
            "E-SYNTAX",
            "`SecretBytes(N)` requires 1 integer length argument",
        ))));
    }
    Some(parse_len_node(parsed, &args[0], "`SecretBytes(N)`"))
}

fn parse_len_node(
    parsed: &ParsedFile<'_>,
    node: &ruby_prism::Node<'_>,
    label: &str,
) -> Result<ZeroType, CompileError> {
    let n = parse_i128_node(node).ok_or_else(|| {
        CompileError::from_diagnostic(Diagnostic::at(
            &parsed.path,
            parsed.span(&node.location()),
            "E-SYNTAX",
            format!("{label} must be a positive integer length"),
        ))
    })?;
    if !(1..=4096).contains(&n) {
        return Err(CompileError::from_diagnostic(Diagnostic::at(
            &parsed.path,
            parsed.span(&node.location()),
            "E-ZERO-BAD-BOUNDS",
            format!("{label} length must be in 1..=4096"),
        )));
    }
    Ok(ZeroType::SecretBytes(n as usize))
}

pub(crate) fn validate_secret_ir(ir: &ZeroCoreIr, diags: &mut Vec<Diagnostic>) {
    let mut check_ty = |ty: &ZeroType, span: Span| {
        if let ZeroType::SecretBytes(n) = ty {
            if !(1..=4096).contains(n) {
                diags.push(Diagnostic::at(
                    &ir.source,
                    span,
                    "E-ZERO-BAD-BOUNDS",
                    format!("secret_bytes length {n} must be in 1..=4096"),
                ));
            }
        }
    };
    for c in &ir.consts {
        check_ty(&c.ty, c.span);
    }
    for st in &ir.states {
        for f in &st.fields {
            check_ty(&f.ty, f.span);
        }
    }
    for step in &ir.steps {
        if let Some(ref ret) = step.returns {
            check_ty(ret, step.span);
        }
        for p in &step.params {
            check_ty(&p.ty, p.span);
        }
    }
    for func in &ir.fns {
        if let Some(ref ret) = func.returns {
            check_ty(ret, func.span);
        }
        for p in &func.params {
            check_ty(&p.ty, p.span);
        }
    }
    for law in &ir.laws {
        for f in &law.forall {
            check_ty(&f.ty, f.span);
        }
    }
    for frame in &ir.frames {
        for f in &frame.fields {
            if f.ty.contains_secret() {
                diags.push(Diagnostic::at(
                    &ir.source,
                    f.span,
                    "E-SECRET-LEAK",
                    format!("secret_bytes field `{}` cannot appear in wire frame `{}`", f.name, frame.name),
                ));
            }
        }
    }
}

pub(crate) fn secret_leak_err(
    ctx: &ZeroBodyCtx<'_>,
    loc: &ruby_prism::Location<'_>,
    msg: impl Into<String>,
) -> CompileError {
    body_err_code(ctx.path, ctx.source, ctx.index, loc, "E-SECRET-LEAK", msg)
}

pub(crate) fn check_secret_binary_op(
    ctx: &ZeroBodyCtx<'_>,
    loc: &ruby_prism::Location<'_>,
    op: &str,
    lhs_secret: bool,
    rhs_secret: bool,
) -> Result<(), CompileError> {
    if !matches!(op, "==" | "!=" | "<" | "<=" | ">" | ">=") {
        return Ok(());
    }
    if lhs_secret || rhs_secret {
        return Err(secret_leak_err(
            ctx,
            loc,
            format!("cannot compare secret value with `{op}`; use `Crypto.ct_eq(a, b)` instead"),
        ));
    }
    Ok(())
}

pub(crate) fn check_secret_cond(
    ctx: &ZeroBodyCtx<'_>,
    loc: &ruby_prism::Location<'_>,
    is_secret: bool,
    label: &str,
) -> Result<(), CompileError> {
    if is_secret {
        return Err(secret_leak_err(
            ctx,
            loc,
            format!("cannot branch or take boolean condition on secret value in `{label}`"),
        ));
    }
    Ok(())
}

pub(crate) fn check_secret_method(
    ctx: &ZeroBodyCtx<'_>,
    loc: &ruby_prism::Location<'_>,
    name: &str,
    is_secret: bool,
) -> Result<(), CompileError> {
    if is_secret && matches!(name, "to_s" | "inspect") {
        return Err(secret_leak_err(
            ctx,
            loc,
            format!("cannot convert secret value with `.{name}`: secrets must not be formatted or serialized"),
        ));
    }
    Ok(())
}

pub(crate) fn crypto_byte_arg(code: &str, atomic: bool, is_secret: bool) -> String {
    let wrapped = if atomic { code.to_string() } else { format!("({code})") };
    if is_secret {
        format!("{wrapped}.as_bytes()")
    } else {
        format!("&{wrapped}")
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn format_ct_eq_call(
    a_code: &str,
    a_atomic: bool,
    a_secret: bool,
    a_len: Option<usize>,
    b_code: &str,
    b_atomic: bool,
    b_secret: bool,
    b_len: Option<usize>,
) -> String {
    let a_arg = crypto_byte_arg(a_code, a_atomic, a_secret);
    let b_arg = crypto_byte_arg(b_code, b_atomic, b_secret);
    if a_len == Some(32) && b_len == Some(32) {
        format!("__r2r_crypto::ct_eq_32({a_arg}, {b_arg})")
    } else {
        format!("__r2r_crypto::ct_eq({a_arg}, {b_arg})")
    }
}

pub(crate) fn compute_reflected_effects(ir: &ZeroCoreIr) -> ReflectedEffects {
    let step_count = ir.steps.len();
    let fn_count = ir.fns.len();
    let law_count = ir.laws.len();
    let total = step_count + fn_count + law_count;
    let mut masks = vec![EffectMask::EMPTY; total];
    let mut idx_by_name: HashMap<String, usize> = HashMap::with_capacity(total);

    for (i, s) in ir.steps.iter().enumerate() {
        masks[i] = EffectMask::from_bits_truncate(s.effect_mask | sig_effect_mask(&s.params, s.returns.as_ref()));
        idx_by_name.insert(format!("{}::{}", s.state, s.name), i);
    }
    for (i, f) in ir.fns.iter().enumerate() {
        let idx = step_count + i;
        masks[idx] = EffectMask::from_bits_truncate(f.effect_mask | sig_effect_mask(&f.params, f.returns.as_ref()));
        idx_by_name.insert(f.name.clone(), idx);
    }
    for (i, l) in ir.laws.iter().enumerate() {
        let idx = step_count + fn_count + i;
        let law_sig = if l.forall.iter().any(|p| p.ty.contains_secret()) { EffectMask::SECRET.bits() } else { 0 };
        masks[idx] = EffectMask::from_bits_truncate(l.effect_mask | law_sig);
    }

    let mut edges = Vec::new();
    for (i, s) in ir.steps.iter().enumerate() {
        for c in &s.callees {
            if let Some(&target) = idx_by_name.get(c) {
                edges.push((i, target));
            }
        }
    }
    for (i, f) in ir.fns.iter().enumerate() {
        let idx = step_count + i;
        for c in &f.callees {
            if let Some(&target) = idx_by_name.get(c) {
                edges.push((idx, target));
            }
        }
    }
    for (i, l) in ir.laws.iter().enumerate() {
        let idx = step_count + fn_count + i;
        for c in &l.callees {
            if let Some(&target) = idx_by_name.get(c) {
                edges.push((idx, target));
            }
        }
    }

    propagate_masks_slice(&mut masks, &edges);

    let steps = masks[..step_count].iter().copied().map(mask_to_effects).collect();
    let fns = masks[step_count..step_count + fn_count].iter().copied().map(mask_to_effects).collect();
    let laws = masks[step_count + fn_count..].iter().copied().map(mask_to_effects).collect();
    ReflectedEffects { steps, fns, laws }
}

