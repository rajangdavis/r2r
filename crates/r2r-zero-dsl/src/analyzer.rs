use crate::ir::{is_valid_rust_ident, is_valid_semver_str, to_pascal_case, to_screaming_snake_case, ZeroBitflags, ZeroCoreIr, ZeroEnum, ZeroType, ZeroValue};
use r2r_core::{CompileError, Diagnostic, Span};
use std::collections::{BTreeMap, BTreeSet};

/// Semantically validate a parsed [`ZeroCoreIr`], enforcing all fail-closed `E-ZERO-*` invariants.
pub fn analyze(ir: &ZeroCoreIr) -> Result<(), CompileError> {
    let mut diags = Vec::new();

    if ir.states.is_empty() && ir.fns.is_empty() && ir.steps.is_empty() && ir.consts.is_empty() && ir.bitflags.is_empty() && ir.frames.is_empty() {
        diags.push(diag(
            ir,
            ir.span,
            "E-ZERO-EMPTY-CORE",
            "core unit must declare at least one `state`, `frame`, `fn`, `step`, or `const`",
        ));
    }

    if !is_valid_semver_str(&ir.version) {
        diags.push(diag(
            ir,
            ir.span,
            "E-SYNTAX",
            format!("invalid core version `{}`", ir.version),
        ));
    }
    let mut check_ident = |kind: &str, name: &str, span: Span| {
        if !is_valid_rust_ident(name) {
            diags.push(diag(
                ir,
                span,
                "E-SYNTAX",
                format!("invalid {kind} identifier `{name}`; must be a valid non-keyword ASCII Rust identifier"),
            ));
        }
    };
    for c in &ir.consts {
        check_ident("const", &c.name, c.span);
    }
    for en in &ir.enums {
        check_ident("enum", &en.name, en.span);
        for v in &en.variants {
            check_ident("enum variant", v, en.span);
        }
    }
    for bf in &ir.bitflags {
        check_ident("bitflags", &bf.name, bf.span);
        for fl in &bf.flags {
            check_ident("bitflag", &fl.name, fl.span);
        }
    }
    for st in &ir.states {
        check_ident("state", &st.name, st.span);
        for f in &st.fields {
            check_ident("field", &f.name, f.span);
        }
        for inv in &st.invariants {
            check_ident("invariant", &inv.name, inv.span);
        }
    }
    for step in &ir.steps {
        check_ident("step", &step.name, step.span);
        for p in &step.params {
            check_ident("param", &p.name, p.span);
        }
    }
    for func in &ir.fns {
        check_ident("fn", &func.name, func.span);
        for p in &func.params {
            check_ident("param", &p.name, p.span);
        }
    }
    for law in &ir.laws {
        check_ident("law", &law.name, law.span);
        for f in &law.forall {
            check_ident("forall", &f.name, f.span);
        }
    }

    let mut const_names = BTreeSet::new();
    for c in &ir.consts {
        if !const_names.insert(c.name.as_str()) {
            diags.push(diag(ir, c.span, "E-ZERO-DUP-DECL", format!("duplicate constant `{}`", c.name)));
        }
    }

    let mut enum_map: BTreeMap<&str, &ZeroEnum> = BTreeMap::new();
    let mut type_names = BTreeSet::new();
    for en in &ir.enums {
        if !type_names.insert(en.name.as_str()) {
            diags.push(diag(ir, en.span, "E-ZERO-DUP-DECL", format!("duplicate enum or type `{}`", en.name)));
        }
        enum_map.insert(en.name.as_str(), en);
        let mut seen_variants = BTreeSet::new();
        for v in &en.variants {
            let norm = to_pascal_case(v);
            if !seen_variants.insert(norm) {
                diags.push(diag(
                    ir,
                    en.span,
                    "E-ZERO-DUP-DECL",
                    format!("duplicate variant `{v}` in enum `{}`", en.name),
                ));
            }
        }
    }

    let mut bitflags_map: BTreeMap<&str, &ZeroBitflags> = BTreeMap::new();
    for bf in &ir.bitflags {
        if !type_names.insert(bf.name.as_str()) {
            diags.push(diag(ir, bf.span, "E-ZERO-DUP-DECL", format!("duplicate bitflags or type `{}`", bf.name)));
        }
        bitflags_map.insert(bf.name.as_str(), bf);
        let mut seen_flags = BTreeSet::new();
        let mut seen_bits = BTreeSet::new();
        for fl in &bf.flags {
            if fl.bit >= 64 {
                diags.push(diag(ir, fl.span, "E-ZERO-BITFLAG-RANGE", format!("bitflag `{}` in `{}` has bit {} >= 64", fl.name, bf.name, fl.bit)));
            }
            let upper = to_screaming_snake_case(&fl.name);
            if matches!(upper.as_str(), "EMPTY" | "ALL") || !seen_flags.insert(upper) {
                diags.push(diag(ir, fl.span, "E-ZERO-DUP-BITFLAG", format!("duplicate or reserved flag `{}` in bitflags `{}`", fl.name, bf.name)));
            }
            if !seen_bits.insert(fl.bit) {
                diags.push(diag(ir, fl.span, "E-ZERO-DUP-BITFLAG", format!("duplicate bit position {} in bitflags `{}`", fl.bit, bf.name)));
            }
        }
    }

    let mut state_names = BTreeSet::new();
    for st in &ir.states {
        if !state_names.insert(st.name.as_str()) || !type_names.insert(st.name.as_str()) {
            diags.push(diag(ir, st.span, "E-ZERO-DUP-DECL", format!("duplicate state or type `{}`", st.name)));
        }
        let mut field_names = BTreeSet::new();
        for f in &st.fields {
            if !field_names.insert(f.name.as_str()) {
                diags.push(diag(
                    ir,
                    f.span,
                    "E-ZERO-DUP-DECL",
                    format!("duplicate field `{}` in state `{}`", f.name, st.name),
                ));
            }
            check_named_type(ir, &f.ty, f.span, &type_names, &mut diags);
            check_bounds(ir, &f.name, &f.ty, f.min, f.max, f.span, &mut diags);
            check_field_default(ir, &f.name, &f.ty, f.default.as_ref(), f.min, f.max, f.span, &enum_map, &bitflags_map, &mut diags);
        }
        let mut inv_names = BTreeSet::new();
        for inv in &st.invariants {
            if !inv_names.insert(inv.name.as_str()) {
                diags.push(diag(
                    ir,
                    inv.span,
                    "E-ZERO-DUP-DECL",
                    format!("duplicate invariant `{}` in state `{}`", inv.name, st.name),
                ));
            }
        }
    }

    for c in &ir.consts {
        check_named_type(ir, &c.ty, c.span, &type_names, &mut diags);
        check_const_value(ir, &c.name, &c.ty, &c.value, c.span, &enum_map, &bitflags_map, &mut diags);
    }

    let mut step_keys = BTreeSet::new();
    for step in &ir.steps {
        if !state_names.contains(step.state.as_str()) {
            diags.push(diag(
                ir,
                step.span,
                "E-ZERO-UNKNOWN-STATE",
                format!("step `{}` references undeclared state `{}`", step.name, step.state),
            ));
        }
        if !step_keys.insert((step.state.as_str(), step.name.as_str())) {
            diags.push(diag(
                ir,
                step.span,
                "E-ZERO-DUP-DECL",
                format!("duplicate step `{}` on state `{}`", step.name, step.state),
            ));
        }
        if let Some(ref ret) = step.returns {
            check_named_type(ir, ret, step.span, &type_names, &mut diags);
        }
        if !step.has_body {
            diags.push(diag(
                ir,
                step.span,
                "E-ZERO-BODY",
                format!("step `{}` is missing a `body` block", step.name),
            ));
        }
        let mut pnames = BTreeSet::new();
        for p in &step.params {
            if !pnames.insert(p.name.as_str()) {
                diags.push(diag(
                    ir,
                    p.span,
                    "E-ZERO-DUP-DECL",
                    format!("duplicate param `{}` in step `{}`", p.name, step.name),
                ));
            }
            check_named_type(ir, &p.ty, p.span, &type_names, &mut diags);
            check_bounds(ir, &p.name, &p.ty, p.min, p.max, p.span, &mut diags);
        }
    }

    let mut fn_names = BTreeSet::new();
    for func in &ir.fns {
        if !fn_names.insert(func.name.as_str()) {
            diags.push(diag(ir, func.span, "E-ZERO-DUP-DECL", format!("duplicate fn `{}`", func.name)));
        }
        if let Some(ref ret) = func.returns {
            check_named_type(ir, ret, func.span, &type_names, &mut diags);
        }
        if !func.has_body {
            diags.push(diag(
                ir,
                func.span,
                "E-ZERO-BODY",
                format!("fn `{}` is missing a `body` block", func.name),
            ));
        }
        let mut pnames = BTreeSet::new();
        for p in &func.params {
            if !pnames.insert(p.name.as_str()) {
                diags.push(diag(
                    ir,
                    p.span,
                    "E-ZERO-DUP-DECL",
                    format!("duplicate param `{}` in fn `{}`", p.name, func.name),
                ));
            }
            check_named_type(ir, &p.ty, p.span, &type_names, &mut diags);
            check_bounds(ir, &p.name, &p.ty, p.min, p.max, p.span, &mut diags);
        }
    }

    let mut law_names = BTreeSet::new();
    for law in &ir.laws {
        if !law_names.insert(law.name.as_str()) {
            diags.push(diag(ir, law.span, "E-ZERO-DUP-DECL", format!("duplicate law `{}`", law.name)));
        }
        if law.cases == 0 {
            diags.push(diag(
                ir,
                law.span,
                "E-ZERO-VACUOUS-LAW",
                format!("law `{}` has `cases: 0` (vacuous law forbidden)", law.name),
            ));
        }
        if !law.has_body {
            diags.push(diag(
                ir,
                law.span,
                "E-ZERO-VACUOUS-LAW",
                format!("law `{}` is missing a `body` block", law.name),
            ));
        }
        let mut fnames = BTreeSet::new();
        for f in &law.forall {
            if !fnames.insert(f.name.as_str()) {
                diags.push(diag(
                    ir,
                    f.span,
                    "E-ZERO-DUP-DECL",
                    format!("duplicate forall param `{}` in law `{}`", f.name, law.name),
                ));
            }
            check_named_type(ir, &f.ty, f.span, &type_names, &mut diags);
            check_bounds(ir, &f.name, &f.ty, f.min, f.max, f.span, &mut diags);
        }
    }

    crate::secret_check::validate_secret_ir(ir, &mut diags);
    crate::reader_frame::validate_frames(ir, &mut diags);

    if diags.is_empty() {
        Ok(())
    } else {
        Err(CompileError::from_diagnostics(diags))
    }
}

fn check_named_type(
    ir: &ZeroCoreIr,
    ty: &ZeroType,
    span: Span,
    known_types: &BTreeSet<&str>,
    diags: &mut Vec<Diagnostic>,
) {
    match ty {
        ZeroType::Named(name) => {
            if !known_types.contains(name.as_str()) {
                diags.push(diag(
                    ir,
                    span,
                    "E-ZERO-UNKNOWN-STATE",
                    format!("unknown state or enum type `{name}`"),
                ));
            }
        }
        ZeroType::Array(elem, len) => {
            if !(1..=4096).contains(len) || !elem.is_array_scalar() {
                diags.push(diag(
                    ir,
                    span,
                    "E-ZERO-BAD-BOUNDS",
                    format!("invalid fixed array type `{}`", ty.as_dsl()),
                ));
            }
            check_named_type(ir, elem, span, known_types, diags);
        }
        _ => {}
    }
}

fn check_bounds(
    ir: &ZeroCoreIr,
    label: &str,
    ty: &ZeroType,
    min: Option<i128>,
    max: Option<i128>,
    span: Span,
    diags: &mut Vec<Diagnostic>,
) {
    if min.is_none() && max.is_none() {
        return;
    }
    let (Some(ty_min), Some(ty_max)) = (ty.min_i128(), ty.max_i128()) else {
        diags.push(diag(
            ir,
            span,
            "E-ZERO-BAD-BOUNDS",
            format!("`min`/`max` bounds on `{label}` require an integer type, got `{}`", ty.as_dsl()),
        ));
        return;
    };
    if let Some(lo) = min {
        if lo < ty_min || lo > ty_max {
            diags.push(diag(
                ir,
                span,
                "E-ZERO-BAD-BOUNDS",
                format!("`min: {lo}` on `{label}` is outside valid range for `{}`", ty.as_dsl()),
            ));
        }
    }
    if let Some(hi) = max {
        if hi < ty_min || hi > ty_max {
            diags.push(diag(
                ir,
                span,
                "E-ZERO-BAD-BOUNDS",
                format!("`max: {hi}` on `{label}` is outside valid range for `{}`", ty.as_dsl()),
            ));
        }
    }
    if let (Some(lo), Some(hi)) = (min, max) {
        if lo > hi {
            diags.push(diag(
                ir,
                span,
                "E-ZERO-BAD-BOUNDS",
                format!("invalid bounds on `{label}`: `min ({lo}) > max ({hi})`"),
            ));
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn check_field_default(
    ir: &ZeroCoreIr,
    name: &str,
    ty: &ZeroType,
    default: Option<&ZeroValue>,
    min: Option<i128>,
    max: Option<i128>,
    span: Span,
    enums: &BTreeMap<&str, &ZeroEnum>,
    bitflags: &BTreeMap<&str, &ZeroBitflags>,
    diags: &mut Vec<Diagnostic>,
) {
    match default {
        Some(ZeroValue::Int(v)) => {
            if let (Some(ty_min), Some(ty_max)) = (ty.min_i128(), ty.max_i128()) {
                if *v < ty_min || *v > ty_max {
                    diags.push(diag(
                        ir,
                        span,
                        "E-ZERO-BAD-BOUNDS",
                        format!("default value `{v}` on field `{name}` overflows `{}`", ty.as_dsl()),
                    ));
                }
            }
            if let Some(lo) = min {
                if *v < lo {
                    diags.push(diag(
                        ir,
                        span,
                        "E-ZERO-BAD-BOUNDS",
                        format!("default value `{v}` on field `{name}` is below `min: {lo}`"),
                    ));
                }
            }
            if let Some(hi) = max {
                if *v > hi {
                    diags.push(diag(
                        ir,
                        span,
                        "E-ZERO-BAD-BOUNDS",
                        format!("default value `{v}` on field `{name}` exceeds `max: {hi}`"),
                    ));
                }
            }
        }
        Some(ZeroValue::Array(items)) => {
            check_array_value(ir, name, ty, items, span, enums, bitflags, diags);
        }
        Some(ZeroValue::EnumVariant { enum_name, variant }) => {
            check_enum_variant(ir, enum_name, variant, span, enums, bitflags, diags);
        }
        None if ty.is_int() => {
            if min.is_some_and(|lo| 0 < lo) || max.is_some_and(|hi| 0 > hi) {
                diags.push(diag(
                    ir,
                    span,
                    "E-ZERO-BAD-BOUNDS",
                    format!("implicit default `0` on field `{name}` is outside declared `[min, max]`; specify an explicit `default:`"),
                ));
            }
        }
        _ => {}
    }
}

#[allow(clippy::too_many_arguments)]
fn check_const_value(
    ir: &ZeroCoreIr,
    name: &str,
    ty: &ZeroType,
    val: &ZeroValue,
    span: Span,
    enums: &BTreeMap<&str, &ZeroEnum>,
    bitflags: &BTreeMap<&str, &ZeroBitflags>,
    diags: &mut Vec<Diagnostic>,
) {
    match val {
        ZeroValue::Int(v) => {
            if let (Some(ty_min), Some(ty_max)) = (ty.min_i128(), ty.max_i128()) {
                if *v < ty_min || *v > ty_max {
                    diags.push(diag(
                        ir,
                        span,
                        "E-ZERO-BAD-BOUNDS",
                        format!("const `{name}` value `{v}` overflows `{}`", ty.as_dsl()),
                    ));
                }
            }
        }
        ZeroValue::Array(items) => {
            check_array_value(ir, name, ty, items, span, enums, bitflags, diags);
        }
        ZeroValue::EnumVariant { enum_name, variant } => {
            check_enum_variant(ir, enum_name, variant, span, enums, bitflags, diags);
        }
        _ => {}
    }
}

#[allow(clippy::too_many_arguments)]
fn check_array_value(
    ir: &ZeroCoreIr,
    name: &str,
    ty: &ZeroType,
    items: &[ZeroValue],
    span: Span,
    enums: &BTreeMap<&str, &ZeroEnum>,
    bitflags: &BTreeMap<&str, &ZeroBitflags>,
    diags: &mut Vec<Diagnostic>,
) {
    let ZeroType::Array(elem_ty, expected) = ty else { return };
    if items.len() != *expected {
        diags.push(diag(
            ir,
            span,
            "E-ZERO-BAD-BOUNDS",
            format!("array `{name}` expects {expected} element(s), got {}", items.len()),
        ));
    }
    for item in items {
        check_const_value(ir, name, elem_ty, item, span, enums, bitflags, diags);
    }
}

fn check_enum_variant(
    ir: &ZeroCoreIr,
    enum_name: &str,
    variant: &str,
    span: Span,
    enums: &BTreeMap<&str, &ZeroEnum>,
    bitflags: &BTreeMap<&str, &ZeroBitflags>,
    diags: &mut Vec<Diagnostic>,
) {
    if let Some(bf) = bitflags.get(enum_name) {
        let upper = to_screaming_snake_case(variant);
        if matches!(upper.as_str(), "EMPTY" | "ALL")
            || bf.flags.iter().any(|f| to_screaming_snake_case(&f.name) == upper)
        {
            return;
        }
        diags.push(diag(ir, span, "E-ZERO-BAD-BOUNDS", format!("unknown flag `{variant}` for bitflags `{enum_name}`")));
        return;
    }
    let Some(en) = enums.get(enum_name) else {
        return;
    };
    let norm = to_pascal_case(variant);
    if !en.variants.iter().any(|v| v == variant || to_pascal_case(v) == norm) {
        diags.push(diag(
            ir,
            span,
            "E-ZERO-BAD-BOUNDS",
            format!("unknown variant `{variant}` for enum `{enum_name}`"),
        ));
    }
}

fn diag(ir: &ZeroCoreIr, span: Span, code: &str, msg: impl Into<String>) -> Diagnostic {
    Diagnostic::at(&ir.source, span, code, msg)
}
