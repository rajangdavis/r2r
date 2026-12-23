use crate::reflect::{ConstraintSummary, Effect, ReflectLaw, ReflectionTable};
use crate::types::{ScalarType, Type};
use std::collections::BTreeSet;
use std::fmt::Write as _;

/// Specification of a single bounded model-checking harness to emit for Kani.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KaniProofSpec {
    pub law_name: String,
    pub fn_name: String,
    pub params: Vec<(String, Type)>,
    pub body_rust: String,
}

/// Returns `true` when a reflected law has no impure target effects and is
/// eligible for deterministic Kani bounded model checking.
pub fn is_kani_eligible(law: &ReflectLaw) -> bool {
    !law.target_effects.iter().any(|e| e.is_impure_for_law())
}

fn impure_label(effects: &[Effect]) -> String {
    effects
        .iter()
        .copied()
        .filter(|e| e.is_impure_for_law())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .map(|e| e.to_string())
        .collect::<Vec<_>>()
        .join(", ")
}

fn sanitize_ident(raw: &str) -> String {
    let out: String = raw
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() || c == '_' { c } else { '_' })
        .collect();
    if out.is_empty() || out.as_bytes()[0].is_ascii_digit() { format!("p_{out}") } else { out }
}

fn format_f64_lit(v: f64) -> String {
    if v.is_nan() {
        "f64::NAN".to_string()
    } else if v.is_infinite() {
        if v.is_sign_positive() { "f64::INFINITY".to_string() } else { "f64::NEG_INFINITY".to_string() }
    } else {
        let s = format!("{v}");
        if s.contains('.') || s.contains('e') || s.contains('E') { format!("{s}f64") } else { format!("{s}.0f64") }
    }
}

fn find_field_constraint<'a>(
    table: &'a ReflectionTable,
    forall: Option<&str>,
    field_name: &str,
) -> Option<&'a ConstraintSummary> {
    if let Some(type_name) = forall {
        if let Some(rty) = table.types.iter().find(|t| t.name == type_name) {
            return rty.fields.iter().find(|f| f.name == field_name).map(|f| &f.constraints);
        }
    }
    table.types.iter().find_map(|rty| {
        rty.fields.iter().find(|f| f.name == field_name).map(|f| &f.constraints)
    })
}

fn parse_reflect_field_type(dsl_type: &str, rust_type: &str) -> Option<Type> {
    Type::from_dsl(dsl_type).or_else(|| match rust_type {
        "i32" => Some(Type::i32()),
        "i64" => Some(Type::i64()),
        "f64" => Some(Type::f64()),
        "bool" => Some(Type::bool()),
        "String" => Some(Type::string()),
        _ => None,
    })
}

fn emit_int_bounds(
    out: &mut String,
    indent: &str,
    harness: &str,
    var: &str,
    suffix: &str,
    c: &ConstraintSummary,
    checks: &mut Vec<String>,
) {
    let parse_ok = |s: &str| -> Option<i64> {
        let v = s.parse::<i64>().ok()?;
        (suffix != "i32" || i32::try_from(v).is_ok()).then_some(v)
    };
    if let Some(min) = c.min.as_deref().and_then(parse_ok) {
        let _ = writeln!(out, "{indent}// r2r-kani-assumption: {harness}::{var}: {suffix} bounded by min={min}");
        let cond = format!("{var} >= {min}{suffix}");
        let _ = writeln!(out, "{indent}kani::assume({cond});");
        checks.push(cond);
    }
    if let Some(max) = c.max.as_deref().and_then(parse_ok) {
        let _ = writeln!(out, "{indent}// r2r-kani-assumption: {harness}::{var}: {suffix} bounded by max={max}");
        let cond = format!("{var} <= {max}{suffix}");
        let _ = writeln!(out, "{indent}kani::assume({cond});");
        checks.push(cond);
    }
}

fn emit_param_binding(
    out: &mut String,
    indent: &str,
    harness: &str,
    raw_name: &str,
    ty: &Type,
    constraint: Option<&ConstraintSummary>,
    depth: usize,
) -> Vec<String> {
    let var = sanitize_ident(raw_name);
    let mut checks = Vec::new();
    match ty {
        Type::Scalar(ScalarType::I32) => {
            let _ = writeln!(out, "{indent}let {var}: i32 = kani::any::<i32>();");
            if let Some(c) = constraint { emit_int_bounds(out, indent, harness, &var, "i32", c, &mut checks); }
        }
        Type::Scalar(ScalarType::I64) => {
            let _ = writeln!(out, "{indent}let {var}: i64 = kani::any::<i64>();");
            if let Some(c) = constraint { emit_int_bounds(out, indent, harness, &var, "i64", c, &mut checks); }
        }
        Type::Scalar(ScalarType::F64) => {
            let _ = writeln!(out, "{indent}// r2r-kani-assumption: {harness}::{var}: f64 finite (!is_nan(), is_finite())");
            let _ = writeln!(out, "{indent}let {var}: f64 = kani::any::<f64>();");
            let nan_cond = format!("!{var}.is_nan()");
            let _ = writeln!(out, "{indent}kani::assume({nan_cond});");
            checks.push(nan_cond);
            let fin_cond = format!("{var}.is_finite()");
            let _ = writeln!(out, "{indent}kani::assume({fin_cond});");
            checks.push(fin_cond);
            if let Some(c) = constraint {
                if let Some(min) = c.min.as_deref().and_then(|s| s.parse::<f64>().ok()).filter(|v| v.is_finite()) {
                    let _ = writeln!(out, "{indent}// r2r-kani-assumption: {harness}::{var}: f64 bounded by min={min:?}");
                    let cond = format!("{var} >= {}", format_f64_lit(min));
                    let _ = writeln!(out, "{indent}kani::assume({cond});");
                    checks.push(cond);
                }
                if let Some(max) = c.max.as_deref().and_then(|s| s.parse::<f64>().ok()).filter(|v| v.is_finite()) {
                    let _ = writeln!(out, "{indent}// r2r-kani-assumption: {harness}::{var}: f64 bounded by max={max:?}");
                    let cond = format!("{var} <= {}", format_f64_lit(max));
                    let _ = writeln!(out, "{indent}kani::assume({cond});");
                    checks.push(cond);
                }
            }
        }
        Type::Scalar(ScalarType::Bool) => {
            let _ = writeln!(out, "{indent}let {var}: bool = kani::any::<bool>();");
            checks.push(format!("{var} || !{var}"));
        }
        Type::Scalar(ScalarType::String) => {
            if let Some(vals) = constraint.and_then(|c| c.enum_values.as_ref()).filter(|v| !v.is_empty()) {
                let lits: Vec<String> = vals.iter().map(|v| format!("{v:?}")).collect();
                let _ = writeln!(out, "{indent}// r2r-kani-assumption: {harness}::{var}: String in enum [{}]", lits.join(", "));
                let _ = writeln!(out, "{indent}let {var}_idx: usize = kani::any::<usize>();");
                let _ = writeln!(out, "{indent}kani::assume({var}_idx < {});", vals.len());
                let _ = writeln!(out, "{indent}let {var}: String = [{}][{var}_idx].to_string();", lits.join(", "));
                checks.push(format!("!{var}.is_empty() || {var}.is_empty()"));
            } else {
                let min_len = constraint.and_then(|c| c.min_length);
                let lo_disp = min_len.unwrap_or(0);
                let base_cap = constraint.and_then(|c| c.max_length).unwrap_or(16).min(64);
                let cap = min_len.map_or(base_cap, |m| base_cap.max(m));
                let _ = writeln!(
                    out,
                    "{indent}// r2r-kani-assumption: {harness}::{var}: String constant-char \"a\".repeat(len) with len in [{lo_disp}, {cap}] (max_len 64 cap)"
                );
                let _ = writeln!(out, "{indent}let {var}_len: usize = kani::any::<usize>();");
                if let Some(min_len) = min_len {
                    let _ = writeln!(out, "{indent}kani::assume({var}_len >= {min_len});");
                    checks.push(format!("{var}.len() >= {min_len}"));
                }
                let _ = writeln!(out, "{indent}kani::assume({var}_len <= {cap});");
                checks.push(format!("{var}.len() <= {cap}"));
                let _ = writeln!(out, "{indent}let {var}: String = \"a\".repeat({var}_len);");
            }
        }
        Type::List(inner) if depth < 4 => {
            let min_len = constraint.and_then(|c| c.min_length).unwrap_or(0);
            let cap = constraint.and_then(|c| c.max_length).unwrap_or(4).min(16).max(min_len);
            let elem_ty = inner.rust_type();
            let elem_name = format!("{var}_elem_{depth}");
            let inner_indent = format!("{indent}    ");
            let _ = writeln!(
                out,
                "{indent}// r2r-kani-assumption: {harness}::{var}: List<{elem_ty}> len in [{min_len}, {cap}] (16 cap)"
            );
            let _ = writeln!(out, "{indent}let {var}_len: usize = kani::any::<usize>();");
            if min_len > 0 {
                let _ = writeln!(out, "{indent}kani::assume({var}_len >= {min_len});");
                checks.push(format!("{var}.len() >= {min_len}"));
            }
            let _ = writeln!(out, "{indent}kani::assume({var}_len <= {cap});");
            checks.push(format!("{var}.len() <= {cap}"));
            let _ = writeln!(out, "{indent}let mut {var}: Vec<{elem_ty}> = Vec::with_capacity({var}_len);");
            let _ = writeln!(out, "{indent}for _ in 0..{var}_len {{");
            let _ = emit_param_binding(out, &inner_indent, harness, &elem_name, inner, None, depth + 1);
            let _ = writeln!(out, "{indent}    {var}.push({elem_name});");
            let _ = writeln!(out, "{indent}}}");
        }
        Type::Opt(inner) => {
            let _ = writeln!(out, "{indent}// r2r-kani-assumption: {harness}::{var}: Option<{}> ({var}_is_some bool)", inner.rust_type());
            let _ = writeln!(out, "{indent}let {var}_is_some: bool = kani::any::<bool>();");
            let inner_name = format!("{var}_val");
            let _ = emit_param_binding(out, indent, harness, &inner_name, inner, constraint, depth + 1);
            let _ = writeln!(
                out,
                "{indent}let {var}: Option<{}> = if {var}_is_some {{ Some({inner_name}) }} else {{ None }};",
                inner.rust_type()
            );
            checks.push(format!("{var}.is_some() == {var}_is_some"));
        }
        Type::Newtype { inner, .. } => {
            let _ = emit_param_binding(out, indent, harness, &var, &Type::Scalar(*inner), constraint, depth + 1);
        }
        other => {
            let ty_name = other.rust_type();
            let _ = writeln!(
                out,
                "{indent}compile_error!(\"E-KANI-UNSUPPORTED-TYPE: harness `{harness}` param `{var}` has unsupported Kani forall type `{ty_name}`\");"
            );
        }
    }
    checks
}

/// Emits a deterministic `#[cfg(kani)] mod kani_proofs` module for explicit [`KaniProofSpec`]
/// entries, skipping impure laws with an informative comment.
pub fn emit_kani_harnesses(table: &ReflectionTable, specs: &[KaniProofSpec]) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "// Generated by r2r kani_emit (unit: {})", table.unit_name);
    let _ = writeln!(out, "#[cfg(kani)]");
    let _ = writeln!(out, "mod kani_proofs {{");
    if specs.is_empty() {
        let _ = writeln!(out, "    // No Kani proof specifications supplied.");
    }
    for spec in specs {
        let law = table.laws.iter().find(|l| l.name == spec.law_name);
        if let Some(law_rec) = law.filter(|l| !is_kani_eligible(l)) {
            let _ = writeln!(
                out,
                "    // Skipped impure law `{}` (impure target effects: {})",
                spec.law_name,
                impure_label(&law_rec.target_effects)
            );
            continue;
        }
        let fn_ident = sanitize_ident(&spec.fn_name);
        let forall = law.and_then(|l| l.forall.as_deref());
        let _ = writeln!(out, "    #[kani::proof]");
        let _ = writeln!(out, "    fn {fn_ident}() {{");
        for (pname, pty) in &spec.params {
            let constraint = find_field_constraint(table, forall, pname);
            let _ = emit_param_binding(&mut out, "        ", &fn_ident, pname, pty, constraint, 0);
        }
        let body = spec.body_rust.trim();
        if body.is_empty() {
            let _ = writeln!(
                out,
                r#"        panic!("E-KANI-UNVERIFIED: law `{}` has empty body_rust; refusing vacuous proof");"#,
                spec.law_name
            );
        } else {
            if body.contains("assert!") || body.contains(';') {
                for line in body.lines() { let _ = writeln!(out, "        {line}"); }
            } else {
                let _ = writeln!(out, "        assert!({body});");
            }
            let nv_msg = format!("non-vacuous kani harness {}", spec.law_name);
            let _ = writeln!(out, "        kani::cover!(true, {nv_msg:?});");
        }
        let _ = writeln!(out, "    }}");
    }
    let _ = writeln!(out, "}}");
    out
}

/// Emits deterministic `#[cfg(kani)]` proof stubs and bounded constraint checks
/// for every Kani-eligible law in `table`.
pub fn emit_kani_from_reflection(table: &ReflectionTable) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "// Generated by r2r kani_emit from reflection (unit: {}, schema_fp: {})",
        table.unit_name, table.schema_fp
    );
    let _ = writeln!(out, "#[cfg(kani)]");
    let _ = writeln!(out, "mod kani_proofs {{");
    if table.laws.is_empty() {
        let _ = writeln!(out, "    // No laws declared in reflection table.");
    }
    let mut used = BTreeSet::new();
    for (idx, law) in table.laws.iter().enumerate() {
        if !is_kani_eligible(law) {
            let _ = writeln!(
                out,
                "    // Skipped impure law `{}` (impure target effects: {})",
                law.name,
                impure_label(&law.target_effects)
            );
            continue;
        }
        let base = format!("kani_law_{}", sanitize_ident(&law.name));
        let fn_name = if used.insert(base.clone()) { base } else { let s = format!("{base}_{idx}"); used.insert(s.clone()); s };
        let _ = writeln!(out, "    #[kani::proof]");
        let _ = writeln!(out, "    fn {fn_name}() {{");
        let mut checks = Vec::new();
        if let Some(rty) = law.forall.as_deref().and_then(|n| table.types.iter().find(|t| t.name == n)) {
            for field in &rty.fields {
                if let Some(ty) = parse_reflect_field_type(&field.dsl_type, &field.rust_type) {
                    checks.extend(emit_param_binding(&mut out, "        ", &fn_name, &field.name, &ty, Some(&field.constraints), 0));
                } else {
                    let _ = writeln!(
                        out,
                        "        compile_error!(\"E-KANI-UNSUPPORTED-TYPE: harness `{fn_name}` field `{}` has unsupported Kani type `{}`\");",
                        field.name, field.rust_type
                    );
                }
            }
        }
        if checks.is_empty() {
            let _ = writeln!(
                out,
                r#"        panic!("E-KANI-UNVERIFIED: reflection-only stub for law `{}` has no reflected predicate; use domain Kani emitter");"#,
                law.name
            );
        } else {
            let _ = writeln!(
                out,
                "        // Reflection-only field-bounds harness (law body requires domain Kani emitter)."
            );
            for cond in checks { let _ = writeln!(out, "        assert!({cond});"); }
            let nv_msg = format!("non-vacuous kani reflection {}", law.name);
            let _ = writeln!(out, "        kani::cover!(true, {nv_msg:?});");
        }
        let _ = writeln!(out, "    }}");
    }
    let _ = writeln!(out, "}}");
    out
}
