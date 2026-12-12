use crate::body::parse_i128_node;
use crate::ir::{is_valid_rust_ident, ZeroCoreIr, ZeroFrame, ZeroFrameField, ZeroType};
use crate::reader_decls::{check_no_impure_effects, err, RUST_ESCAPE_CALLS};
use r2r_core::prism_util::{as_string, as_symbol_or_string, block_children, DslCall, ParsedFile};
use r2r_core::{CompileError, Diagnostic, Span};
use std::collections::BTreeSet;

const ALLOC_TYPES: &[&str] = &[
    "string", "str", "vec", "array", "list", "hash", "map", "box", "rc", "arc",
    "btree_map", "hash_map", "set", "btree_set", "hash_set",
];
const FLOAT_TYPES: &[&str] = &["f32", "f64", "float", "double"];

pub(crate) fn parse_frame(
    parsed: &ParsedFile<'_>,
    call: &DslCall<'_>,
    allow_float: bool,
) -> Result<ZeroFrame, CompileError> {
    let name = call
        .pos
        .first()
        .and_then(as_symbol_or_string)
        .ok_or_else(|| err(parsed, &call.loc, "E-SYNTAX", "`frame` requires a name symbol"))?;

    let magic = match call.kw_get("magic") {
        Some(node) => {
            let s = as_string(node).ok_or_else(|| {
                err(parsed, &node.location(), "E-ZERO-BAD-FRAME", "`magic:` must be a 4-byte string")
            })?;
            let b = s.as_bytes();
            if b.len() != 4 {
                return Err(err(
                    parsed,
                    &node.location(),
                    "E-ZERO-BAD-FRAME",
                    format!("`magic:` must be exactly 4 bytes, got {}", b.len()),
                ));
            }
            Some([b[0], b[1], b[2], b[3]])
        }
        None => None,
    };

    let version = match call.kw_get("version") {
        Some(node) => {
            let v = parse_i128_node(node).ok_or_else(|| {
                err(parsed, &node.location(), "E-ZERO-BAD-FRAME", "`version:` must be an integer in 0..=255")
            })?;
            let ver = u8::try_from(v).map_err(|_| {
                err(parsed, &node.location(), "E-ZERO-BAD-FRAME", format!("`version:` {v} out of range 0..=255"))
            })?;
            Some(ver)
        }
        None => None,
    };

    let max_payload = match call.kw_get("max_payload") {
        Some(node) => {
            let v = parse_i128_node(node).ok_or_else(|| {
                err(parsed, &node.location(), "E-ZERO-BAD-FRAME", "`max_payload:` must be an integer in 0..=u32::MAX")
            })?;
            u32::try_from(v).map_err(|_| {
                err(parsed, &node.location(), "E-ZERO-BAD-FRAME", format!("`max_payload:` {v} out of range 0..=u32::MAX"))
            })?
        }
        None => 65_535u32,
    };

    let blk = call
        .block
        .as_ref()
        .ok_or_else(|| err(parsed, &call.loc, "E-SYNTAX", "`frame` requires a `do ... end` block"))?;

    let mut fields = Vec::new();
    for child in block_children(blk, &parsed.index, &parsed.path, parsed.source)? {
        if RUST_ESCAPE_CALLS.contains(&child.name.as_str()) {
            return Err(err(parsed, &child.loc, "E-ZERO-NO-RUST", "raw Rust escapes are forbidden in Zero-Core"));
        }
        check_no_impure_effects(parsed, &child)?;
        if child.name != "field" {
            return Err(err(
                parsed,
                &child.loc,
                "E-SYNTAX",
                format!("expected `field` inside `frame`, got `{}`", child.name),
            ));
        }
        fields.push(parse_frame_field(parsed, &child, allow_float)?);
    }

    Ok(ZeroFrame { name, magic, version, max_payload, fields, span: parsed.span(&call.loc) })
}

fn parse_frame_field(
    parsed: &ParsedFile<'_>,
    call: &DslCall<'_>,
    allow_float: bool,
) -> Result<ZeroFrameField, CompileError> {
    let name = call
        .pos
        .first()
        .and_then(as_symbol_or_string)
        .ok_or_else(|| err(parsed, &call.loc, "E-SYNTAX", "frame `field` requires a name symbol"))?;
    let ty = parse_frame_field_type(parsed, call, allow_float)?;
    let min = parse_opt_int_bound(parsed, call, "min")?;
    let max = parse_opt_int_bound(parsed, call, "max")?;
    Ok(ZeroFrameField { name, ty, min, max, span: parsed.span(&call.loc) })
}

fn parse_frame_field_type(
    parsed: &ParsedFile<'_>,
    call: &DslCall<'_>,
    allow_float: bool,
) -> Result<ZeroType, CompileError> {
    if let Some(bytes_node) = call.kw_get("bytes") {
        let n = parse_i128_node(bytes_node).ok_or_else(|| {
            err(parsed, &bytes_node.location(), "E-SYNTAX", "`bytes:` must be a positive integer length")
        })?;
        if !(1..=64).contains(&n) {
            return Err(err(parsed, &bytes_node.location(), "E-ZERO-BAD-FRAME", "frame `bytes:` length must be in 1..=64"));
        }
        return Ok(ZeroType::Bytes(n as usize));
    }
    let ty_node = call
        .pos
        .get(1)
        .or_else(|| call.kw_get("type"))
        .ok_or_else(|| err(parsed, &call.loc, "E-SYNTAX", "missing frame field type specification"))?;
    if ty_node.as_array_node().is_some() {
        return Err(err(parsed, &ty_node.location(), "E-ZERO-BAD-FRAME", "array types are not permitted in wire `frame` fields; use fixed scalar or `:bytesN`"));
    }
    let raw = as_symbol_or_string(ty_node).ok_or_else(|| {
        err(parsed, &ty_node.location(), "E-SYNTAX", "frame field type must be a symbol (e.g. `:u64`, `:u32`, `:u8`, `:bytes16`)")
    })?;
    let lower = raw.to_ascii_lowercase();
    if ALLOC_TYPES.contains(&lower.as_str()) {
        return Err(err(parsed, &ty_node.location(), "E-ZERO-NO-ALLOC", format!("heap-allocating type `:{raw}` is forbidden in Zero-Core")));
    }
    if FLOAT_TYPES.contains(&lower.as_str()) {
        if !allow_float {
            return Err(err(parsed, &ty_node.location(), "E-ZERO-NO-FLOAT", format!("floating-point type `:{raw}` is forbidden in Zero-Core wire frames")));
        }
        return Ok(if lower == "f32" { ZeroType::F32 } else { ZeroType::F64 });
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
            if let Some(rest) = raw.strip_prefix("bytes") {
                if let Ok(n) = rest.parse::<usize>() {
                    return Ok(ZeroType::Bytes(n));
                }
            }
            Ok(ZeroType::Named(raw))
        }
    }
}

fn parse_opt_int_bound(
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

pub(crate) fn validate_frames(ir: &ZeroCoreIr, diags: &mut Vec<Diagnostic>) {
    let mut existing_types = BTreeSet::new();
    for e in &ir.enums { existing_types.insert(e.name.as_str()); }
    for b in &ir.bitflags { existing_types.insert(b.name.as_str()); }
    for s in &ir.states { existing_types.insert(s.name.as_str()); }
    let mut seen_frames = BTreeSet::new();

    for frame in &ir.frames {
        let valid_name = is_valid_rust_ident(&frame.name)
            && frame.name.as_bytes().first().is_some_and(u8::is_ascii_uppercase)
            && frame.name != "FrameError";
        if !valid_name {
            push_diag(ir, frame.span, "E-SYNTAX", format!("invalid frame identifier `{}`; must be a PascalCase non-reserved Rust identifier", frame.name), diags);
        }
        if existing_types.contains(frame.name.as_str()) || !seen_frames.insert(frame.name.as_str()) {
            push_diag(ir, frame.span, "E-ZERO-DUP-DECL", format!("duplicate frame or type `{}`", frame.name), diags);
        }
        if frame.fields.is_empty() {
            push_diag(ir, frame.span, "E-ZERO-BAD-FRAME", format!("frame `{}` must declare at least one `field`", frame.name), diags);
        }
        let mut seen_fields = BTreeSet::new();
        for f in &frame.fields {
            if !is_valid_rust_ident(&f.name) {
                push_diag(ir, f.span, "E-SYNTAX", format!("invalid frame field identifier `{}`", f.name), diags);
            }
            if !seen_fields.insert(f.name.as_str()) {
                push_diag(ir, f.span, "E-ZERO-DUP-DECL", format!("duplicate field `{}` in frame `{}`", f.name, frame.name), diags);
            }
            if !is_allowed_wire_type(&f.ty) {
                push_diag(ir, f.span, "E-ZERO-BAD-FRAME", format!("field `{}` in frame `{}` has unsupported wire type `{}`; wire frames allow bool, u8, u16, u32, u64, i32, i64, or bytes1..=bytes64", f.name, frame.name, f.ty.as_dsl()), diags);
            }
            check_frame_field_bounds(ir, &f.name, &f.ty, f.min, f.max, f.span, diags);
        }
        match frame.header_size() {
            None => push_diag(ir, frame.span, "E-ZERO-BAD-FRAME", format!("frame `{}` header size overflow or invalid field layout", frame.name), diags),
            Some(hdr_sz) => {
                let fits = u64::try_from(hdr_sz)
                    .ok()
                    .and_then(|h| h.checked_add(u64::from(frame.max_payload)))
                    .is_some_and(|total| total <= u64::from(u32::MAX));
                if !fits {
                    push_diag(ir, frame.span, "E-ZERO-BAD-FRAME", format!("frame `{}` header_size ({hdr_sz}) + max_payload ({}) exceeds u32::MAX", frame.name, frame.max_payload), diags);
                }
            }
        }
    }
}

fn is_allowed_wire_type(ty: &ZeroType) -> bool {
    matches!(ty, ZeroType::Bool | ZeroType::U8 | ZeroType::U16 | ZeroType::U32 | ZeroType::U64 | ZeroType::I32 | ZeroType::I64)
        || matches!(ty, ZeroType::Bytes(n) if (1..=64).contains(n))
}

fn check_frame_field_bounds(ir: &ZeroCoreIr, label: &str, ty: &ZeroType, min: Option<i128>, max: Option<i128>, span: Span, diags: &mut Vec<Diagnostic>) {
    if min.is_none() && max.is_none() { return; }
    let (Some(ty_min), Some(ty_max)) = (ty.min_i128(), ty.max_i128()) else {
        push_diag(ir, span, "E-ZERO-BAD-BOUNDS", format!("`min`/`max` bounds on `{label}` require an integer type, got `{}`", ty.as_dsl()), diags);
        return;
    };
    if let Some(lo) = min {
        if lo < ty_min || lo > ty_max {
            push_diag(ir, span, "E-ZERO-BAD-BOUNDS", format!("`min: {lo}` on `{label}` is outside valid range for `{}`", ty.as_dsl()), diags);
        }
    }
    if let Some(hi) = max {
        if hi < ty_min || hi > ty_max {
            push_diag(ir, span, "E-ZERO-BAD-BOUNDS", format!("`max: {hi}` on `{label}` is outside valid range for `{}`", ty.as_dsl()), diags);
        }
    }
    if let (Some(lo), Some(hi)) = (min, max) {
        if lo > hi {
            push_diag(ir, span, "E-ZERO-BAD-BOUNDS", format!("invalid bounds on `{label}`: `min ({lo}) > max ({hi})`"), diags);
        }
    }
}

fn push_diag(ir: &ZeroCoreIr, span: Span, code: &str, msg: impl Into<String>, diags: &mut Vec<Diagnostic>) {
    diags.push(Diagnostic::at(&ir.source, span, code, msg));
}
