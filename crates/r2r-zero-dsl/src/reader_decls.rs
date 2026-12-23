use crate::body::{parse_f64_node, parse_i128_node};
use crate::ir::{
    ZeroConst, ZeroEnum, ZeroField, ZeroFn, ZeroForall, ZeroInvariant, ZeroLaw, ZeroParam,
    ZeroState, ZeroStep, ZeroType, ZeroValue,
};
use r2r_core::prism_util::{
    as_bool, as_string_array, as_symbol, as_symbol_or_string, block_children, DslCall, ParsedFile,
};
use r2r_core::{CompileError, Diagnostic};

const ALLOC_TYPES: &[&str] = &[
    "string", "str", "vec", "array", "list", "hash", "map", "box", "rc", "arc",
    "btree_map", "hash_map", "set", "btree_set", "hash_set",
];

const FLOAT_TYPES: &[&str] = &["f32", "f64", "float", "double"];

pub(crate) const RUST_ESCAPE_CALLS: &[&str] = &["rust", "rust_fn", "rust_crate", "crate", "extern"];

pub(crate) fn check_effect_call(parsed: &ParsedFile<'_>, call: &DslCall<'_>) -> Result<(), CompileError> {
    for arg in &call.pos {
        validate_effect_node(parsed, arg)?;
    }
    Ok(())
}

pub(crate) fn check_no_impure_effects(parsed: &ParsedFile<'_>, call: &DslCall<'_>) -> Result<(), CompileError> {
    if let Some(node) = call.kw_get("effect").or_else(|| call.kw_get("effects")) {
        validate_effect_node(parsed, node)?;
    }
    Ok(())
}

pub(crate) fn validate_effect_node(parsed: &ParsedFile<'_>, node: &ruby_prism::Node<'_>) -> Result<(), CompileError> {
    if let Some(list) = as_string_array(node) {
        for item in list {
            if item != "pure" {
                return Err(err(
                    parsed,
                    &node.location(),
                    "E-ZERO-NO-EFFECT",
                    format!("impure effect `:{item}` is forbidden in Zero-Core; every core unit is strictly `Effect::Pure`"),
                ));
            }
        }
        return Ok(());
    }
    if let Some(single) = as_symbol_or_string(node) {
        if single != "pure" {
            return Err(err(
                parsed,
                &node.location(),
                "E-ZERO-NO-EFFECT",
                format!("impure effect `:{single}` is forbidden in Zero-Core; every core unit is strictly `Effect::Pure`"),
            ));
        }
        return Ok(());
    }
    Err(err(parsed, &node.location(), "E-ZERO-NO-EFFECT", "impure or unrecognized effect declaration in Zero-Core"))
}

pub(crate) fn parse_const(
    parsed: &ParsedFile<'_>,
    call: &DslCall<'_>,
    allow_float: bool,
) -> Result<ZeroConst, CompileError> {
    let name = call
        .pos
        .first()
        .and_then(|n| {
            as_symbol_or_string(n).or_else(|| {
                n.as_constant_read_node()
                    .map(|c| String::from_utf8_lossy(c.name().as_slice()).into_owned())
            })
        })
        .ok_or_else(|| err(parsed, &call.loc, "E-SYNTAX", "`const` requires a name symbol"))?;
    let ty = parse_type_from_call(parsed, call, 1, allow_float)?;
    let val_node = call
        .pos
        .get(2)
        .or_else(|| call.kw_get("value"))
        .ok_or_else(|| err(parsed, &call.loc, "E-SYNTAX", "`const` requires a literal value"))?;
    let value = parse_value(parsed, val_node, &ty, allow_float)?;
    Ok(ZeroConst { name, ty, value, span: parsed.span(&call.loc) })
}

pub(crate) fn parse_enum(parsed: &ParsedFile<'_>, call: &DslCall<'_>) -> Result<ZeroEnum, CompileError> {
    let name = call
        .pos
        .first()
        .and_then(as_symbol_or_string)
        .ok_or_else(|| err(parsed, &call.loc, "E-SYNTAX", "`enum` requires a name symbol"))?;
    let mut variants = Vec::new();
    if let Some(vnode) = call.kw_get("variants") {
        let list = as_string_array(vnode).ok_or_else(|| {
            err(parsed, &vnode.location(), "E-SYNTAX", "`variants:` must be an array of symbols")
        })?;
        variants.extend(list);
    }
    if let Some(blk) = call.block.as_ref() {
        for child in block_children(blk, &parsed.index, &parsed.path, parsed.source)? {
            if child.name != "variant" {
                return Err(err(parsed, &child.loc, "E-SYNTAX", "expected `variant :name` inside `enum`"));
            }
            let v = child
                .pos
                .first()
                .and_then(as_symbol_or_string)
                .ok_or_else(|| err(parsed, &child.loc, "E-SYNTAX", "`variant` requires a symbol name"))?;
            variants.push(v);
        }
    }
    if variants.is_empty() {
        return Err(err(parsed, &call.loc, "E-SYNTAX", "`enum` requires at least one variant"));
    }
    Ok(ZeroEnum { name, variants, span: parsed.span(&call.loc) })
}

pub(crate) fn parse_state<'a>(
    parsed: &ParsedFile<'a>,
    call: &DslCall<'a>,
    allow_float: bool,
) -> Result<(ZeroState, Vec<(usize, ruby_prism::BlockNode<'a>)>), CompileError> {
    let name = call
        .pos
        .first()
        .and_then(as_symbol_or_string)
        .ok_or_else(|| err(parsed, &call.loc, "E-SYNTAX", "`state` requires a name symbol"))?;
    let blk = call
        .block
        .as_ref()
        .ok_or_else(|| err(parsed, &call.loc, "E-SYNTAX", "`state` requires a `do ... end` block"))?;

    let mut fields = Vec::new();
    let mut invariants = Vec::new();
    let mut inv_blocks = Vec::new();

    for child in block_children(blk, &parsed.index, &parsed.path, parsed.source)? {
        if RUST_ESCAPE_CALLS.contains(&child.name.as_str()) {
            return Err(err(parsed, &child.loc, "E-ZERO-NO-RUST", "raw Rust escapes are forbidden in Zero-Core"));
        }
        check_no_impure_effects(parsed, &child)?;
        match child.name.as_str() {
            "field" => fields.push(parse_field(parsed, &child, allow_float)?),
            "invariant" => {
                let iname = child
                    .pos
                    .first()
                    .and_then(as_symbol_or_string)
                    .ok_or_else(|| err(parsed, &child.loc, "E-SYNTAX", "`invariant` requires a name symbol"))?;
                let iblk = child.block.ok_or_else(|| {
                    err(parsed, &child.loc, "E-ZERO-BODY", "`invariant` requires a predicate block")
                })?;
                let idx = invariants.len();
                invariants.push(ZeroInvariant {
                    name: iname,
                    param_name: String::new(),
                    body_rust: String::new(),
                    span: parsed.span(&child.loc),
                });
                inv_blocks.push((idx, iblk));
            }
            other => {
                return Err(err(parsed, &child.loc, "E-SYNTAX", format!("unknown directive `{other}` inside `state`")));
            }
        }
    }

    Ok((ZeroState { name, fields, invariants, span: parsed.span(&call.loc) }, inv_blocks))
}

fn parse_field(parsed: &ParsedFile<'_>, call: &DslCall<'_>, allow_float: bool) -> Result<ZeroField, CompileError> {
    let name = call
        .pos
        .first()
        .and_then(as_symbol_or_string)
        .ok_or_else(|| err(parsed, &call.loc, "E-SYNTAX", "`field` requires a name symbol"))?;
    let ty = parse_type_from_call(parsed, call, 1, allow_float)?;
    let default = match call.kw_get("default") {
        Some(n) => Some(parse_value(parsed, n, &ty, allow_float)?),
        None => None,
    };
    let min = parse_opt_bound(parsed, call, "min")?;
    let max = parse_opt_bound(parsed, call, "max")?;
    Ok(ZeroField { name, ty, default, min, max, span: parsed.span(&call.loc) })
}

pub(crate) fn parse_step<'a>(
    parsed: &ParsedFile<'a>,
    call: &DslCall<'a>,
    allow_float: bool,
) -> Result<(ZeroStep, Option<ruby_prism::BlockNode<'a>>), CompileError> {
    let name = call
        .pos
        .first()
        .and_then(as_symbol_or_string)
        .ok_or_else(|| err(parsed, &call.loc, "E-SYNTAX", "`step` requires a name symbol"))?;
    let state = call
        .kw_get("state")
        .and_then(as_symbol_or_string)
        .ok_or_else(|| err(parsed, &call.loc, "E-SYNTAX", "`step` requires `state: :StateName`"))?;
    let returns = match call.kw_get("returns") {
        Some(n) => Some(parse_type_node(parsed, n, allow_float)?),
        None => None,
    };
    let blk = call
        .block
        .as_ref()
        .ok_or_else(|| err(parsed, &call.loc, "E-SYNTAX", "`step` requires a `do ... end` block"))?;

    let mut params = Vec::new();
    let mut body_blk = None;
    for child in block_children(blk, &parsed.index, &parsed.path, parsed.source)? {
        if RUST_ESCAPE_CALLS.contains(&child.name.as_str()) {
            return Err(err(parsed, &child.loc, "E-ZERO-NO-RUST", "raw Rust escapes are forbidden in Zero-Core"));
        }
        check_no_impure_effects(parsed, &child)?;
        match child.name.as_str() {
            "param" => params.push(parse_param(parsed, &child, allow_float)?),
            "body" => {
                if body_blk.is_some() {
                    return Err(err(parsed, &child.loc, "E-ZERO-DUP-DECL", "duplicate `body` block in `step`"));
                }
                body_blk = Some(child.block.ok_or_else(|| {
                    err(parsed, &child.loc, "E-ZERO-BODY", "`body` requires a `do ... end` block")
                })?);
            }
            other => {
                return Err(err(parsed, &child.loc, "E-SYNTAX", format!("unknown directive `{other}` inside `step`")));
            }
        }
    }

    let has_body = body_blk.is_some();
    Ok((
        ZeroStep {
            name,
            state,
            returns,
            params,
            state_param_name: String::new(),
            body_rust: String::new(),
            has_body,
            effect_mask: 0,
            callees: Vec::new(),
            span: parsed.span(&call.loc),
        },
        body_blk,
    ))
}

pub(crate) fn parse_fn<'a>(
    parsed: &ParsedFile<'a>,
    call: &DslCall<'a>,
    allow_float: bool,
) -> Result<(ZeroFn, Option<ruby_prism::BlockNode<'a>>), CompileError> {
    let name = call
        .pos
        .first()
        .and_then(as_symbol_or_string)
        .ok_or_else(|| err(parsed, &call.loc, "E-SYNTAX", "`fn` requires a name symbol"))?;
    let returns = match call.kw_get("returns") {
        Some(n) => Some(parse_type_node(parsed, n, allow_float)?),
        None => None,
    };
    let blk = call
        .block
        .as_ref()
        .ok_or_else(|| err(parsed, &call.loc, "E-SYNTAX", "`fn` requires a `do ... end` block"))?;

    let mut params = Vec::new();
    let mut body_blk = None;
    for child in block_children(blk, &parsed.index, &parsed.path, parsed.source)? {
        if RUST_ESCAPE_CALLS.contains(&child.name.as_str()) {
            return Err(err(parsed, &child.loc, "E-ZERO-NO-RUST", "raw Rust escapes are forbidden in Zero-Core"));
        }
        check_no_impure_effects(parsed, &child)?;
        match child.name.as_str() {
            "param" => params.push(parse_param(parsed, &child, allow_float)?),
            "body" => {
                if body_blk.is_some() {
                    return Err(err(parsed, &child.loc, "E-ZERO-DUP-DECL", "duplicate `body` block in `fn`"));
                }
                body_blk = Some(child.block.ok_or_else(|| {
                    err(parsed, &child.loc, "E-ZERO-BODY", "`body` requires a `do ... end` block")
                })?);
            }
            other => {
                return Err(err(parsed, &child.loc, "E-SYNTAX", format!("unknown directive `{other}` inside `fn`")));
            }
        }
    }

    let has_body = body_blk.is_some();
    Ok((
        ZeroFn {
            name,
            returns,
            params,
            body_rust: String::new(),
            has_body,
            effect_mask: 0,
            callees: Vec::new(),
            span: parsed.span(&call.loc),
        },
        body_blk,
    ))
}

pub(crate) fn parse_law<'a>(
    parsed: &ParsedFile<'a>,
    call: &DslCall<'a>,
    allow_float: bool,
) -> Result<(ZeroLaw, Option<ruby_prism::BlockNode<'a>>), CompileError> {
    let name = call
        .pos
        .first()
        .and_then(as_symbol_or_string)
        .ok_or_else(|| err(parsed, &call.loc, "E-SYNTAX", "`law` requires a name symbol"))?;
    let cases = match call.kw_get("cases") {
        Some(n) => {
            let v = parse_i128_node(n).ok_or_else(|| {
                err(parsed, &n.location(), "E-SYNTAX", "`cases:` must be a non-negative integer")
            })?;
            u32::try_from(v).map_err(|_| {
                err(parsed, &n.location(), "E-ZERO-VACUOUS-LAW", "`cases:` must fit in u32")
            })?
        }
        None => 64,
    };
    let blk = call
        .block
        .as_ref()
        .ok_or_else(|| err(parsed, &call.loc, "E-ZERO-VACUOUS-LAW", "`law` requires a `do ... end` block"))?;

    let mut forall = Vec::new();
    let mut body_blk = None;
    for child in block_children(blk, &parsed.index, &parsed.path, parsed.source)? {
        if RUST_ESCAPE_CALLS.contains(&child.name.as_str()) {
            return Err(err(parsed, &child.loc, "E-ZERO-NO-RUST", "raw Rust escapes are forbidden in Zero-Core"));
        }
        check_no_impure_effects(parsed, &child)?;
        match child.name.as_str() {
            "forall" => {
                let p = parse_param(parsed, &child, allow_float)?;
                forall.push(ZeroForall { name: p.name, ty: p.ty, min: p.min, max: p.max, span: p.span });
            }
            "body" => {
                if body_blk.is_some() {
                    return Err(err(parsed, &child.loc, "E-ZERO-DUP-DECL", "duplicate `body` block in `law`"));
                }
                body_blk = child.block;
            }
            other => {
                return Err(err(parsed, &child.loc, "E-SYNTAX", format!("unknown directive `{other}` inside `law`")));
            }
        }
    }

    let has_body = body_blk.is_some();
    Ok((
        ZeroLaw { name, cases, forall, body_rust: String::new(), has_body, effect_mask: 0, callees: Vec::new(), span: parsed.span(&call.loc) },
        body_blk,
    ))
}

fn parse_param(parsed: &ParsedFile<'_>, call: &DslCall<'_>, allow_float: bool) -> Result<ZeroParam, CompileError> {
    let name = call
        .pos
        .first()
        .and_then(as_symbol_or_string)
        .ok_or_else(|| err(parsed, &call.loc, "E-SYNTAX", "`param` requires a name symbol"))?;
    let ty = parse_type_from_call(parsed, call, 1, allow_float)?;
    let min = parse_opt_bound(parsed, call, "min")?;
    let max = parse_opt_bound(parsed, call, "max")?;
    Ok(ZeroParam { name, ty, min, max, span: parsed.span(&call.loc) })
}

fn parse_type_from_call(
    parsed: &ParsedFile<'_>,
    call: &DslCall<'_>,
    pos_idx: usize,
    allow_float: bool,
) -> Result<ZeroType, CompileError> {
    if let Some(res) = crate::secret_check::parse_secret_bytes_kw(parsed, call) {
        return res;
    }
    if let Some(bytes_node) = call.kw_get("bytes") {
        let n = parse_i128_node(bytes_node).ok_or_else(|| {
            err(parsed, &bytes_node.location(), "E-SYNTAX", "`bytes:` must be a positive integer length")
        })?;
        if !(1..=4096).contains(&n) {
            return Err(err(parsed, &bytes_node.location(), "E-ZERO-BAD-BOUNDS", "`bytes:` length must be in 1..=4096"));
        }
        return Ok(ZeroType::Bytes(n as usize));
    }
    if let Some(fixed_node) = call.kw_get("fixed").or_else(|| call.kw_get("array")) {
        return parse_fixed_array_type(parsed, fixed_node, allow_float);
    }
    if let Some(ty_node) = call.pos.get(pos_idx).or_else(|| call.kw_get("type")) {
        return parse_type_node(parsed, ty_node, allow_float);
    }
    Err(err(parsed, &call.loc, "E-SYNTAX", "missing Zero-Core type specification"))
}

fn parse_fixed_array_type(parsed: &ParsedFile<'_>, node: &ruby_prism::Node<'_>, allow_float: bool) -> Result<ZeroType, CompileError> {
    let Some(arr) = node.as_array_node() else {
        return Err(err(parsed, &node.location(), "E-ZERO-BAD-BOUNDS", "fixed array type expects `[:elem, len]`"));
    };
    let elems: Vec<_> = arr.elements().iter().collect();
    if elems.len() != 2 {
        return Err(err(parsed, &node.location(), "E-ZERO-BAD-BOUNDS", "fixed array type expects `[:elem, len]`"));
    }
    if elems[0].as_array_node().is_some() {
        return Err(err(parsed, &elems[0].location(), "E-ZERO-BAD-BOUNDS", "nested array types are forbidden in Zero-Core"));
    }
    let elem_ty = parse_type_node(parsed, &elems[0], allow_float)?;
    if !elem_ty.is_array_scalar() {
        return Err(err(parsed, &elems[0].location(), "E-ZERO-BAD-BOUNDS", "fixed array element type must be a scalar primitive"));
    }
    let len = parse_i128_node(&elems[1]).ok_or_else(|| {
        err(parsed, &elems[1].location(), "E-ZERO-BAD-BOUNDS", "fixed array length must be a compile-time integer in 1..=4096")
    })?;
    if !(1..=4096).contains(&len) {
        return Err(err(parsed, &elems[1].location(), "E-ZERO-BAD-BOUNDS", "fixed array length must be in 1..=4096"));
    }
    Ok(ZeroType::Array(Box::new(elem_ty), len as usize))
}

fn parse_type_node(parsed: &ParsedFile<'_>, node: &ruby_prism::Node<'_>, allow_float: bool) -> Result<ZeroType, CompileError> {
    if let Some(arr) = node.as_array_node() {
        let elems: Vec<_> = arr.elements().iter().collect();
        if elems.len() == 2 && parse_i128_node(&elems[1]).is_some() {
            return parse_fixed_array_type(parsed, node, allow_float);
        }
        return Err(err(
            parsed,
            &node.location(),
            "E-ZERO-NO-ALLOC",
            "dynamic array/list types are forbidden in Zero-Core (heap allocation is disallowed; use fixed `bytes: N` or `[:T, N]`)",
        ));
    }
    if let Some(res) = crate::secret_check::parse_secret_bytes_type_node(parsed, node, None) {
        return res;
    }
    let raw = as_symbol_or_string(node).ok_or_else(|| {
        err(parsed, &node.location(), "E-SYNTAX", "type must be a symbol (e.g. `:u64`, `:bool`, `:bytes32`)")
    })?;
    let lower = raw.to_ascii_lowercase();
    if ALLOC_TYPES.contains(&lower.as_str()) {
        return Err(err(
            parsed,
            &node.location(),
            "E-ZERO-NO-ALLOC",
            format!("heap-allocating type `:{raw}` is forbidden in Zero-Core (`#![no_std]`, zero-`alloc` required)"),
        ));
    }
    if FLOAT_TYPES.contains(&lower.as_str()) {
        if !allow_float {
            return Err(err(
                parsed,
                &node.location(),
                "E-ZERO-NO-FLOAT",
                format!("floating-point type `:{raw}` is forbidden in Zero-Core (bit-exact deterministic integer arithmetic required)"),
            ));
        }
        return match raw.as_str() {
            "f32" => Ok(ZeroType::F32),
            "f64" => Ok(ZeroType::F64),
            _ => Err(err(parsed, &node.location(), "E-SYNTAX", "use explicit `:f32` or `:f64` for floating-point types")),
        };
    }
    match raw.as_str() {
        "bool" => Ok(ZeroType::Bool),
        "u8" => Ok(ZeroType::U8),
        "u16" => Ok(ZeroType::U16),
        "u32" => Ok(ZeroType::U32),
        "u64" => Ok(ZeroType::U64),
        "i32" => Ok(ZeroType::I32),
        "i64" => Ok(ZeroType::I64),
        "usize" => Ok(ZeroType::Usize),
        _ => {
            if let Some(res) = crate::secret_check::parse_secret_bytes_type_node(parsed, node, Some(&raw)) {
                return res;
            }
            if let Some(rest) = raw.strip_prefix("bytes") {
                if let Ok(n) = rest.parse::<usize>() {
                    if (1..=4096).contains(&n) {
                        return Ok(ZeroType::Bytes(n));
                    }
                    return Err(err(parsed, &node.location(), "E-ZERO-BAD-BOUNDS", "fixed byte array length must be in 1..=4096"));
                }
            }
            Ok(ZeroType::Named(raw))
        }
    }
}

fn parse_value(
    parsed: &ParsedFile<'_>,
    node: &ruby_prism::Node<'_>,
    ty: &ZeroType,
    allow_float: bool,
) -> Result<ZeroValue, CompileError> {
    if !allow_float && parse_f64_node(node).is_some() {
        return Err(err(parsed, &node.location(), "E-ZERO-NO-FLOAT", "floating-point literals are forbidden in Zero-Core"));
    }
    if node.as_string_node().is_some() || node.as_interpolated_string_node().is_some() {
        return Err(err(parsed, &node.location(), "E-ZERO-NO-ALLOC", "string literals are forbidden in Zero-Core"));
    }
    match ty {
        ZeroType::Bool => {
            let b = as_bool(node).ok_or_else(|| err(parsed, &node.location(), "E-SYNTAX", "expected boolean literal"))?;
            Ok(ZeroValue::Bool(b))
        }
        ZeroType::F32 | ZeroType::F64 => {
            let v = parse_f64_node(node)
                .or_else(|| parse_i128_node(node).map(|i| i as f64))
                .ok_or_else(|| err(parsed, &node.location(), "E-SYNTAX", "expected numeric literal"))?;
            let finite = match ty {
                ZeroType::F32 => (v as f32).is_finite(),
                _ => v.is_finite(),
            };
            if !finite {
                return Err(err(parsed, &node.location(), "E-ZERO-BAD-BOUNDS", "non-finite float literal is forbidden"));
            }
            Ok(ZeroValue::FloatBits(v.to_bits()))
        }
        ZeroType::Bytes(n) | ZeroType::SecretBytes(n) => {
            if parse_i128_node(node) == Some(0) {
                return Ok(ZeroValue::ZeroBytes(*n));
            }
            Err(err(parsed, &node.location(), "E-SYNTAX", "byte array default must be `0` (zero-filled)"))
        }
        ZeroType::Array(elem_ty, expected_len) => {
            let Some(arr) = node.as_array_node() else {
                return Err(err(parsed, &node.location(), "E-SYNTAX", "expected fixed array literal `[...]`"));
            };
            let elems: Vec<_> = arr.elements().iter().collect();
            if elems.len() != *expected_len {
                return Err(err(
                    parsed,
                    &node.location(),
                    "E-ZERO-BAD-BOUNDS",
                    format!("fixed array literal expects {expected_len} element(s), got {}", elems.len()),
                ));
            }
            let mut out = Vec::with_capacity(elems.len());
            for e in &elems {
                out.push(parse_value(parsed, e, elem_ty, allow_float)?);
            }
            Ok(ZeroValue::Array(out))
        }
        ZeroType::Named(ename) => {
            if let Some(sym) = as_symbol(node) {
                return Ok(ZeroValue::EnumVariant { enum_name: ename.clone(), variant: sym });
            }
            if let Some(cp) = node.as_constant_path_node() {
                if let (Some(parent), Some(v)) = (cp.parent().and_then(|p| p.as_constant_read_node()), cp.name()) {
                    let pname = String::from_utf8_lossy(parent.name().as_slice()).into_owned();
                    let vname = String::from_utf8_lossy(v.as_slice()).into_owned();
                    if pname == *ename {
                        return Ok(ZeroValue::EnumVariant { enum_name: ename.clone(), variant: vname });
                    }
                }
            }
            Err(err(parsed, &node.location(), "E-SYNTAX", format!("expected enum variant literal for `{ename}`")))
        }
        _ => {
            let v = parse_i128_node(node).ok_or_else(|| err(parsed, &node.location(), "E-SYNTAX", "expected integer literal"))?;
            Ok(ZeroValue::Int(v))
        }
    }
}

fn parse_opt_bound(
    parsed: &ParsedFile<'_>,
    call: &DslCall<'_>,
    key: &str,
) -> Result<Option<i128>, CompileError> {
    let Some(node) = call.kw_get(key) else { return Ok(None) };
    if node.as_float_node().is_some() {
        return Err(err(parsed, &node.location(), "E-ZERO-NO-FLOAT", "floating-point bounds are forbidden in Zero-Core"));
    }
    let v = parse_i128_node(node)
        .ok_or_else(|| err(parsed, &node.location(), "E-ZERO-BAD-BOUNDS", format!("`{key}:` must be an integer")))?;
    Ok(Some(v))
}

pub(crate) fn err(
    parsed: &ParsedFile<'_>,
    loc: &ruby_prism::Location<'_>,
    code: &str,
    msg: impl Into<String>,
) -> CompileError {
    CompileError::from_diagnostic(Diagnostic::at(&parsed.path, parsed.span(loc), code, msg))
}
