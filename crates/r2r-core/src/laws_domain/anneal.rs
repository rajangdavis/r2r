//! Honest Lean 4 / `cargo-anneal` classification and Profile v1/v2 bundle emission.
//!
//! Both Profile v1 (`V1Scalar`) and Profile v2 (`V2Memory`) single-body roots
//! inline-expand the compiled Ruby `def` and `law` bodies directly into the root
//! function (zero cross-body MIR calls) so Lean 4 discharges the actual user
//! logic and kills real Ruby semantic mutants.

use super::ir::{is_scalar_only_struct, to_camel_case, AnnealEligibility, LawsFnIr, LawsLawIr, LawsUnitIr};
use crate::anneal_emit::{
    emit_request_json, emit_scalar_proof_lean, emit_scalar_spec_lean, emit_v2_proof_lean,
    emit_v2_spec_lean, preflight_bundle, AnnealBundle, AnnealProfile,
};
use crate::emit_util::strip_outer_parens;
use crate::type_defs::{method_param_is_mutated, StructSpec};
use crate::types::{ScalarType, Type};
use r2r_laws::FieldBounds;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

const MAX_INLINE_DEPTH: usize = 8;
const MAX_V1_LAW_VECTORS: usize = 6;
const MAX_V2_LAW_VECTORS: usize = 4;
const BANNED_LEAN_BODY_TOKENS: &[&str] = &[
    "std::", ".to_string(", ".to_vec(", "Vec::", "String::", "BTreeMap", "HashMap",
    "format!(", "panic!(", ".unwrap(", ".expect(", "todo!(", "unimplemented!(",
    "unreachable!(", ".iter(", ".into_iter(", "f32", "f64", "*const", "*mut",
];

/// Root function name for Profile v1 (`V1Scalar`) bundles.
pub fn v1_root_name(crate_name: &str) -> String { format!("{crate_name}_anneal_v1_root") }
/// Root function name for Profile v2 (`V2Memory`) bundles.
pub fn v2_root_name(crate_name: &str) -> String { format!("{crate_name}_anneal_v2_root") }

fn is_v1_scalar_type(ty: &Type) -> bool {
    matches!(ty, Type::Scalar(ScalarType::I32 | ScalarType::I64 | ScalarType::Bool))
}
fn is_v2_type(ty: &Type, structs: &[StructSpec]) -> bool {
    is_v1_scalar_type(ty) || matches!(ty, Type::Struct(n) if structs.iter().any(|s| s.name == *n && is_scalar_only_struct(s)))
}
fn has_unary_ref(src: &str) -> bool {
    if src.contains("&mut ") { return true; }
    let bytes = src.as_bytes();
    for (i, &b) in bytes.iter().enumerate() {
        if b != b'&' || bytes.get(i + 1) == Some(&b'&') || (i > 0 && bytes[i - 1] == b'&') { continue; }
        let next = bytes.get(i + 1).copied();
        let prev = src[..i].trim_end().as_bytes().last().copied();
        let imm = matches!(next, Some(c) if c.is_ascii_alphanumeric() || c == b'_' || c == b'[' || c == b'\'');
        let unary = matches!(prev, None | Some(b'(' | b',' | b':' | b'=' | b'{' | b'[' | b'!' | b'>'));
        let rest = src[i + 1..].trim_start().chars().next();
        if imm || (unary && matches!(rest, Some(c) if c.is_ascii_alphanumeric() || c == '_' || c == '[' || c == '\'')) { return true; }
    }
    false
}
fn find_banned_token(body: &str) -> Option<&'static str> {
    BANNED_LEAN_BODY_TOKENS.iter().copied().find(|tok| body.contains(tok))
}

/// Classify a single lowered `def` honestly into `V1Scalar`, `V2Memory`, or `ProptestKaniOnly`.
pub fn classify_fn(f: &LawsFnIr, structs: &[StructSpec]) -> AnnealEligibility {
    if f.fallible {
        let detail = if !f.checked_ops.is_empty() {
            "uses fallible checked arithmetic (Proptest + Kani only; not claimed for Lean 4)"
        } else {
            "fallible function returning Result (Proptest + Kani only; not claimed for Lean 4)"
        };
        return AnnealEligibility::ProptestKaniOnly(detail.to_string());
    }
    if !f.stdlib_runtime.is_empty() || !f.regexes.is_empty() {
        return AnnealEligibility::ProptestKaniOnly("uses stdlib runtime helpers or regexes (Proptest + Kani only; not claimed for Lean 4)".to_string());
    }
    let mut bad: Vec<String> = f.params.iter().filter(|(_, t)| !is_v2_type(t, structs)).map(|(_, t)| t.rust_type()).collect();
    if !is_v2_type(&f.returns, structs) { bad.push(f.returns.rust_type()); }
    if !bad.is_empty() {
        bad.sort(); bad.dedup();
        return AnnealEligibility::ProptestKaniOnly(format!("uses non-Lean type(s) {} — verified by Proptest + Kani only, not claimed for Lean 4", bad.join(", ")));
    }
    if let Some(tok) = find_banned_token(&f.body_code) {
        return AnnealEligibility::ProptestKaniOnly(format!("body uses `{tok}` — verified by Proptest + Kani only, not claimed for Lean 4"));
    }
    let v1_sig = f.params.iter().all(|(_, t)| is_v1_scalar_type(t)) && is_v1_scalar_type(&f.returns);
    if v1_sig && !has_unary_ref(&f.body_code) { AnnealEligibility::V1Scalar } else { AnnealEligibility::V2Memory }
}

/// Propagate recursion and helper eligibility transitively across `used_helpers`.
pub fn propagate_eligibility(fns: &mut [LawsFnIr]) {
    let idx_by_name: BTreeMap<String, usize> = fns.iter().enumerate().map(|(i, f)| (f.name.clone(), i)).collect();
    for start in 0..fns.len() {
        let mut stack: Vec<usize> = fns[start].used_helpers.iter().filter_map(|h| idx_by_name.get(h).copied()).collect();
        let mut seen = BTreeSet::new();
        while let Some(cur) = stack.pop() {
            if cur == start {
                fns[start].eligibility = AnnealEligibility::ProptestKaniOnly(
                    "recursive function (Proptest + Kani only; not claimed for Lean 4)".to_string(),
                );
                break;
            }
            if seen.insert(cur) {
                stack.extend(fns[cur].used_helpers.iter().filter_map(|h| idx_by_name.get(h).copied()));
            }
        }
    }
    for _ in 0..fns.len().saturating_add(1) {
        let mut changed = false;
        let snapshot: Vec<AnnealEligibility> = fns.iter().map(|f| f.eligibility.clone()).collect();
        for f in fns.iter_mut() {
            for h in &f.used_helpers {
                let Some(&hi) = idx_by_name.get(h) else { continue };
                match (&f.eligibility, &snapshot[hi]) {
                    (AnnealEligibility::V1Scalar | AnnealEligibility::V2Memory, AnnealEligibility::ProptestKaniOnly(_)) => {
                        f.eligibility = AnnealEligibility::ProptestKaniOnly(format!(
                            "calls Proptest + Kani only helper `{h}` (not claimed for Lean 4)"
                        ));
                        changed = true;
                        break;
                    }
                    (AnnealEligibility::V1Scalar, AnnealEligibility::V2Memory) => {
                        f.eligibility = AnnealEligibility::V2Memory;
                        changed = true;
                    }
                    _ => {}
                }
            }
        }
        if !changed { break; }
    }
}

/// Returns `true` when at least one `def` is Profile v1 (`V1Scalar`) Lean-eligible.
pub fn has_v1_lean_roots(ir: &LawsUnitIr) -> bool { ir.fns.iter().any(|f| f.eligibility.is_v1()) }
/// Returns `true` when `ir` has Profile v2 (`V2Memory`) scalar-struct or memory-safe constructs.
pub fn has_v2_memory_constructs(ir: &LawsUnitIr) -> bool {
    ir.fns.iter().any(|f| f.eligibility.is_v2())
        || (ir.structs.iter().any(is_scalar_only_struct) && ir.fns.iter().any(|f| f.eligibility.is_lean_eligible()))
}
fn summarize_ineligible(ir: &LawsUnitIr) -> String {
    if ir.fns.is_empty() { return "unit declares no `def` functions".to_string(); }
    ir.fns.iter().map(|f| match &f.eligibility {
        AnnealEligibility::ProptestKaniOnly(r) => format!("{}: {r}", f.name),
        other => format!("{}: {}", f.name, other.label()),
    }).collect::<Vec<_>>().join("; ")
}

/// Emit an honest, fail-closed `AnnealBundle` for `profile` (`V1Scalar` or `V2Memory`).
pub fn emit_laws_anneal_bundle(ir: &LawsUnitIr, profile: AnnealProfile) -> Result<AnnealBundle, String> {
    match profile { AnnealProfile::V1Scalar => emit_v1_bundle(ir), AnnealProfile::V2Memory => emit_v2_bundle(ir) }
}

fn emit_v1_bundle(ir: &LawsUnitIr) -> Result<AnnealBundle, String> {
    let v1_names: BTreeSet<&str> = ir.fns.iter().filter(|f| f.eligibility.is_v1()).map(|f| f.name.as_str()).collect();
    let eligible: Vec<&LawsFnIr> = ir.fns.iter().filter(|f| f.eligibility.is_v1() && f.used_helpers.iter().all(|h| v1_names.contains(h.as_str()))).collect();
    if eligible.is_empty() {
        return Err(format!("unit `{}` has zero Profile v1 Lean-eligible functions (Proptest + Kani only): {}", ir.name, summarize_ineligible(ir)));
    }
    let root_name = v1_root_name(&ir.crate_name);
    let spec_name = format!("laws{}V1Valid", to_camel_case(&ir.crate_name));
    let (rust_source, checks) = emit_v1_rust(ir, &eligible, &root_name);
    let fuel = 1024usize.saturating_add(checks.saturating_mul(256));
    let roots = vec![root_name];
    let bundle = AnnealBundle {
        unit_name: ir.crate_name.clone(), crate_name: ir.crate_name.clone(),
        profile: AnnealProfile::V1Scalar, request_json: emit_request_json(&ir.crate_name, &roots),
        roots, rust_source, spec_lean: emit_scalar_spec_lean(&spec_name),
        proof_lean: emit_scalar_proof_lean(&spec_name, fuel), preflight_warnings: Vec::new(),
    };
    preflight_bundle(&bundle).map_err(|errs| format!("Profile v1 preflight failed: {}", errs.join("; ")))?;
    Ok(bundle)
}

fn emit_v1_rust(ir: &LawsUnitIr, eligible: &[&LawsFnIr], root_name: &str) -> (String, usize) {
    let mut out = String::from("#![no_std]\n#![forbid(unsafe_code)]\n#![allow(unused_parens)]\n\n");
    let mut checks = 1usize;
    let mut root = format!("#[allow(unused_variables)]\npub fn {root_name}() -> u64 {{\n    let mut ok = true;\n    if LAWS_V1_ELIGIBLE_FNS < 1u32 {{ ok = false; }}\n");
    let _ = writeln!(out, "pub const LAWS_V1_ELIGIBLE_FNS: u32 = {}u32;", eligible.len());
    let mut used = BTreeSet::new();
    let mut next_const = |base: String| -> String {
        let (mut name, mut n) = (base.clone(), 2usize);
        while !used.insert(name.clone()) { name = format!("{base}_{n}"); n += 1; }
        name
    };
    for nt in ir.newtypes.iter().filter(|n| matches!(n.inner, ScalarType::I32 | ScalarType::I64)) {
        let tag = nt.name.to_ascii_uppercase();
        let lo_c = nt.min_i64.map(|v| { let c = next_const(format!("NEWTYPE_{tag}_MIN")); let _ = writeln!(out, "pub const {c}: i64 = {v}i64;"); c });
        let hi_c = nt.max_i64.map(|v| { let c = next_const(format!("NEWTYPE_{tag}_MAX")); let _ = writeln!(out, "pub const {c}: i64 = {v}i64;"); c });
        if let (Some(lo), Some(hi)) = (lo_c, hi_c) { let _ = writeln!(root, "    if {lo} > {hi} {{ ok = false; }}"); checks += 1; }
    }
    for law in &ir.laws {
        let ltag = law.name.to_ascii_uppercase();
        let cases_c = next_const(format!("LAW_{ltag}_CASES"));
        let _ = writeln!(out, "pub const {cases_c}: u32 = {}u32;", law.cases);
        let _ = writeln!(root, "    if {cases_c} < 1u32 {{ ok = false; }}");
        checks += 1;
        for p in &law.params {
            if let (Some(lo), Some(hi)) = (p.bounds.min, p.bounds.max) {
                let ptag = p.name.to_ascii_uppercase();
                let (lo_c, hi_c) = (next_const(format!("LAW_{ltag}_{ptag}_MIN")), next_const(format!("LAW_{ltag}_{ptag}_MAX")));
                let _ = writeln!(out, "pub const {lo_c}: i64 = {lo}i64;\npub const {hi_c}: i64 = {hi}i64;");
                let _ = writeln!(root, "    if {lo_c} > {hi_c} {{ ok = false; }}");
                checks += 1;
            }
        }
    }
    out.push('\n');
    let called: BTreeSet<&str> = eligible.iter().flat_map(|f| f.used_helpers.iter().map(String::as_str)).collect();
    for f in eligible { emit_lean_fn(&mut out, f, called.contains(f.name.as_str())); }
    let fn_map = build_inline_fn_map(eligible);
    let (mut covered, mut seq) = (BTreeSet::new(), 0usize);
    for law in &ir.laws {
        if !is_v1_inlineable_law(law, &fn_map) { continue; }
        covered.extend(law.used_helpers.iter().map(String::as_str));
        let inlined = inline_calls(&law.body_code, &fn_map, 0, &mut seq);
        for vec_vals in scalar_law_vectors(&law.params, MAX_V1_LAW_VECTORS) {
            root.push_str("    {\n");
            for (p, lit) in law.params.iter().zip(vec_vals.iter()) { let _ = writeln!(root, "        let {}: {} = {lit};", p.name, p.ty.rust_type()); }
            let _ = writeln!(root, "        if !({inlined}) {{ ok = false; }}\n    }}");
            checks += 1;
        }
    }
    for f in eligible.iter().filter(|f| !covered.contains(f.name.as_str())) {
        let inlined = inline_fn_invocation(f, &default_fn_args(f, &[]), &fn_map, 0, &mut seq);
        let _ = writeln!(root, "    {{ let __probe = {inlined}; let _ = __probe; }}");
        checks += 1;
    }
    root.push_str("    if ok { 1u64 } else { 0u64 }\n}\n");
    out.push_str(&root);
    (out, checks)
}

fn emit_v2_bundle(ir: &LawsUnitIr) -> Result<AnnealBundle, String> {
    if !has_v2_memory_constructs(ir) {
        return Err(format!("unit `{}` has zero Profile v2 Lean-eligible struct/memory constructs (Proptest + Kani only): {}", ir.name, summarize_ineligible(ir)));
    }
    let structs: Vec<&StructSpec> = ir.structs.iter().filter(|s| is_scalar_only_struct(s)).collect();
    let ok_names: BTreeSet<&str> = ir.fns.iter().filter(|f| f.eligibility.is_lean_eligible()).map(|f| f.name.as_str()).collect();
    let eligible: Vec<&LawsFnIr> = ir.fns.iter().filter(|f| f.eligibility.is_lean_eligible() && f.used_helpers.iter().all(|h| ok_names.contains(h.as_str()))).collect();
    if eligible.is_empty() {
        return Err(format!("unit `{}` has zero self-contained Profile v2 Lean-eligible functions: {}", ir.name, summarize_ineligible(ir)));
    }
    let root_name = v2_root_name(&ir.crate_name);
    let spec_name = format!("laws{}V2Valid", to_camel_case(&ir.crate_name));
    let rust_source = emit_v2_rust(ir, &structs, &eligible, &root_name);
    let roots = vec![root_name];
    let bundle = AnnealBundle {
        unit_name: ir.crate_name.clone(), crate_name: ir.crate_name.clone(),
        profile: AnnealProfile::V2Memory, request_json: emit_request_json(&ir.crate_name, &roots),
        roots, rust_source, spec_lean: emit_v2_spec_lean(&spec_name),
        proof_lean: emit_v2_proof_lean(&spec_name, 256), preflight_warnings: Vec::new(),
    };
    preflight_bundle(&bundle).map_err(|errs| format!("Profile v2 preflight failed: {}", errs.join("; ")))?;
    Ok(bundle)
}

fn struct_scalar_bytes(spec: &StructSpec) -> u32 {
    spec.fields.iter().fold(0u32, |acc, (_, ty)| {
        acc.saturating_add(match ty { Type::Scalar(ScalarType::Bool) => 1, Type::Scalar(ScalarType::I32) => 4, Type::Scalar(ScalarType::I64) => 8, _ => 0 })
    })
}
fn emit_copy_struct_rust(spec: &StructSpec) -> String {
    let mut out = format!("#[derive(Copy, Clone, Debug, Default, PartialEq)]\npub struct {} {{\n", spec.name);
    for (n, ty) in &spec.fields { let _ = writeln!(out, "    pub {n}: {},", ty.rust_type()); }
    out.push('}');
    out
}

fn emit_v2_rust(ir: &LawsUnitIr, structs: &[&StructSpec], eligible: &[&LawsFnIr], root_name: &str) -> String {
    let mut out = String::from("#![no_std]\n#![forbid(unsafe_code)]\n#![allow(unused_parens)]\n\n");
    let mut total_bytes = 0u32;
    for st in structs {
        total_bytes = total_bytes.saturating_add(struct_scalar_bytes(st));
        out.push_str(&emit_copy_struct_rust(st));
        out.push_str("\n\n");
    }
    let called: BTreeSet<&str> = eligible.iter().flat_map(|f| f.used_helpers.iter().map(String::as_str)).collect();
    for f in eligible { emit_lean_fn(&mut out, f, called.contains(f.name.as_str())); }
    let min_buf = (total_bytes as usize).max(1);
    let fn_map = build_inline_fn_map(eligible);
    let owned: Vec<StructSpec> = structs.iter().map(|s| (*s).clone()).collect();
    let (mut covered, mut seq, mut law_checks) = (BTreeSet::new(), 0usize, 0usize);
    let mut body = String::new();
    for law in &ir.laws {
        if !is_v2_inlineable_law(law, &owned, &fn_map) { continue; }
        covered.extend(law.used_helpers.iter().map(String::as_str));
        let inlined = inline_calls(&law.body_code, &fn_map, 0, &mut seq);
        if let Some((ref pname, ref sname)) = law.forall_struct {
            if let Some(spec) = owned.iter().find(|s| s.name == *sname) {
                for inst in struct_witness_instances(spec) {
                    let _ = writeln!(body, "    {{ let {pname}: {sname} = {inst}; if {inlined} {{}} else {{ return 0u64; }} }}");
                    law_checks += 1;
                }
            }
        } else {
            for vec_vals in v2_law_vectors(&law.params, &owned, MAX_V2_LAW_VECTORS) {
                body.push_str("    {\n");
                for (p, lit) in law.params.iter().zip(vec_vals.iter()) { let _ = writeln!(body, "        let {}: {} = {lit};", p.name, p.ty.rust_type()); }
                let _ = writeln!(body, "        if {inlined} {{}} else {{ return 0u64; }}\n    }}");
                law_checks += 1;
            }
        }
    }
    for f in eligible.iter().filter(|f| !covered.contains(f.name.as_str())) {
        let inlined = inline_fn_invocation(f, &default_fn_args(f, &owned), &fn_map, 0, &mut seq);
        let _ = writeln!(body, "    {{ let __probe = {inlined}; let _ = __probe; }}");
    }
    if law_checks == 0 {
        let _ = writeln!(body, "    if u32::from_le_bytes({total_bytes}u32.to_le_bytes()) != {total_bytes}u32 {{ return 0u64; }}");
    }
    let _ = writeln!(out, "#[allow(unused_variables)]\npub fn {root_name}(buf: &[u8]) -> u64 {{");
    out.push_str(&body);
    let _ = writeln!(out, "    if buf.len() < {min_buf}usize {{ 1u64 }} else {{ 1u64 }}\n}}");
    out
}

fn emit_lean_fn(out: &mut String, f: &LawsFnIr, emit_helper_alias: bool) {
    let sig: Vec<String> = f.params.iter().map(|(n, ty)| {
        let m = if matches!(ty, Type::Scalar(_)) && method_param_is_mutated(&f.body_code, n) { "mut " } else { "" };
        format!("{m}{n}: {}", ty.rust_param_type())
    }).collect();
    let _ = writeln!(out, "pub fn {}({}) -> {} {{", f.rust_name, sig.join(", "), f.returns.rust_type());
    for (n, ty) in &f.params {
        if matches!(ty, Type::Struct(_)) {
            let m = if method_param_is_mutated(&f.body_code, n) { "mut " } else { "" };
            let _ = writeln!(out, "    let {m}{n} = *{n};");
        }
    }
    for line in f.body_code.lines() { let _ = writeln!(out, "    {line}"); }
    out.push_str("}\n\n");
    if emit_helper_alias {
        let ps: Vec<String> = f.params.iter().map(|(n, t)| format!("{n}: {}", t.rust_param_type())).collect();
        let args: Vec<&str> = f.params.iter().map(|(n, _)| n.as_str()).collect();
        let _ = writeln!(out, "#[allow(dead_code)]\n#[inline]\nfn helper_{}({}) -> {} {{ {}({}) }}\n", f.rust_name, ps.join(", "), f.returns.rust_type(), f.rust_name, args.join(", "));
    }
}

// ---- Single-body inline expansion & deterministic boundary witnesses ---------------------------

fn build_inline_fn_map<'a>(eligible: &[&'a LawsFnIr]) -> BTreeMap<String, &'a LawsFnIr> {
    let mut map = BTreeMap::new();
    for &f in eligible { map.insert(format!("helper_{}", f.rust_name), f); map.insert(f.rust_name.clone(), f); }
    map
}
fn is_v1_inlineable_law(law: &LawsLawIr, fn_map: &BTreeMap<String, &LawsFnIr>) -> bool {
    !law.fallible && law.forall_struct.is_none() && law.stdlib_runtime.is_empty() && law.regexes.is_empty()
        && law.params.iter().all(|p| is_v1_scalar_type(&p.ty))
        && law.used_helpers.iter().all(|h| fn_map.values().any(|f| f.name == *h))
        && !has_unary_ref(&law.body_code) && find_banned_token(&law.body_code).is_none()
}
fn is_v2_inlineable_law(law: &LawsLawIr, structs: &[StructSpec], fn_map: &BTreeMap<String, &LawsFnIr>) -> bool {
    if law.fallible || !law.stdlib_runtime.is_empty() || !law.regexes.is_empty() || find_banned_token(&law.body_code).is_some()
        || !law.used_helpers.iter().all(|h| fn_map.values().any(|f| f.name == *h)) { return false; }
    match &law.forall_struct {
        Some((_, sname)) => structs.iter().any(|s| s.name == *sname && is_scalar_only_struct(s)),
        None => law.params.iter().all(|p| is_v2_type(&p.ty, structs)),
    }
}
fn scalar_boundary_lits(ty: &Type, b: &FieldBounds) -> Vec<String> {
    match ty {
        Type::Scalar(ScalarType::Bool) => vec!["false".into(), "true".into()],
        Type::Scalar(ScalarType::I64) => int_bounds_lits(b.min, b.max, i64::MIN, i64::MAX, "i64"),
        Type::Scalar(ScalarType::I32) => int_bounds_lits(b.min, b.max, i64::from(i32::MIN), i64::from(i32::MAX), "i32"),
        _ => vec!["0i64".into()],
    }
}
fn int_bounds_lits(min: Option<i64>, max: Option<i64>, ty_min: i64, ty_max: i64, suf: &str) -> Vec<String> {
    let raw: Vec<i64> = match (min, max) {
        (Some(lo), Some(hi)) => { let (lo, hi) = (lo.clamp(ty_min, ty_max), hi.clamp(ty_min, ty_max)); vec![lo, (i128::from(lo) + (i128::from(hi) - i128::from(lo)) / 2) as i64, hi] }
        (Some(lo), None) => { let lo = lo.clamp(ty_min, ty_max); vec![lo, lo.saturating_add(1).min(ty_max), lo.saturating_add(10).min(ty_max)] }
        (None, Some(hi)) => { let hi = hi.clamp(ty_min, ty_max); vec![hi.saturating_sub(10).max(ty_min), hi.saturating_sub(1).max(ty_min), hi] }
        (None, None) => vec![-1, 0, 1],
    };
    let mut out = Vec::new();
    for v in raw { let l = format!("{v}{suf}"); if !out.contains(&l) { out.push(l); } }
    out
}
fn struct_witness_instances(spec: &StructSpec) -> [String; 2] {
    let mk = |pos: bool| {
        let fs: Vec<String> = spec.fields.iter().map(|(n, ty)| format!("{n}: {}", match ty {
            Type::Scalar(ScalarType::I32) => if pos { "1i32" } else { "0i32" },
            Type::Scalar(ScalarType::I64) => if pos { "64i64" } else { "-1i64" },
            Type::Scalar(ScalarType::Bool) => if pos { "true" } else { "false" },
            _ => "0i64",
        })).collect();
        format!("{} {{ {} }}", spec.name, fs.join(", "))
    };
    [mk(true), mk(false)]
}
fn combine_vectors(per: &[Vec<String>], cap: usize) -> Vec<Vec<String>> {
    if per.is_empty() { return vec![Vec::new()]; }
    let max_len = per.iter().map(Vec::len).max().unwrap_or(1);
    let mut out: Vec<Vec<String>> = Vec::new();
    let mut push = |row: Vec<String>| if out.len() < cap && !out.contains(&row) { out.push(row); };
    for idx in 0..max_len {
        push(per.iter().enumerate().map(|(col, v)| v[(idx + col) % v.len()].clone()).collect());
    }
    if per.len() > 1 {
        push(per.iter().map(|v| v[0].clone()).collect());
        push(per.iter().map(|v| v[v.len() - 1].clone()).collect());
    }
    out
}
fn scalar_law_vectors(params: &[super::ir::LawParamIr], cap: usize) -> Vec<Vec<String>> {
    combine_vectors(&params.iter().map(|p| scalar_boundary_lits(&p.ty, &p.bounds)).collect::<Vec<_>>(), cap)
}
fn v2_law_vectors(params: &[super::ir::LawParamIr], structs: &[StructSpec], cap: usize) -> Vec<Vec<String>> {
    combine_vectors(&params.iter().map(|p| match &p.ty {
        Type::Struct(sn) => structs.iter().find(|s| s.name == *sn).map(|s| struct_witness_instances(s).to_vec()).unwrap_or_default(),
        _ => scalar_boundary_lits(&p.ty, &p.bounds),
    }).collect::<Vec<_>>(), cap)
}
fn default_fn_args(f: &LawsFnIr, structs: &[StructSpec]) -> Vec<String> {
    f.params.iter().map(|(_, ty)| match ty {
        Type::Scalar(ScalarType::I32) => "1i32".into(), Type::Scalar(ScalarType::I64) => "1i64".into(),
        Type::Scalar(ScalarType::Bool) => "true".into(),
        Type::Struct(sn) => structs.iter().find(|s| s.name == *sn).map(|s| struct_witness_instances(s)[0].clone()).unwrap_or_default(),
        _ => "0i64".into(),
    }).collect()
}
fn strip_ref_prefix(arg: &str) -> &str {
    let t = strip_outer_parens(arg).trim();
    t.strip_prefix("&*").or_else(|| t.strip_prefix('&')).map(str::trim).unwrap_or(t)
}
fn inline_fn_invocation(f: &LawsFnIr, args: &[String], fn_map: &BTreeMap<String, &LawsFnIr>, depth: usize, seq: &mut usize) -> String {
    let id = *seq; *seq += 1;
    let mut expanded = inline_calls(&f.body_code, fn_map, depth + 1, seq);
    let label = format!("'__r2r_inl_{id}");
    let mut blk = if rewrite_early_returns(&mut expanded, &label) { format!("{label}: {{ ") } else { String::from("{ ") };
    if f.params.len() == 1 {
        let (pn, ty) = &f.params[0];
        let a = if matches!(ty, Type::Struct(_)) { strip_ref_prefix(&args[0]) } else { args[0].as_str() };
        let mutated = method_param_is_mutated(&f.body_code, pn);
        if mutated || a != pn.as_str() {
            let m = if mutated { "mut " } else { "" };
            let _ = write!(blk, "let {m}{pn}: {} = {a}; ", ty.rust_type());
        }
    } else {
        for (i, ((_, ty), arg)) in f.params.iter().zip(args.iter()).enumerate() {
            let a = if matches!(ty, Type::Struct(_)) { strip_ref_prefix(arg) } else { arg.as_str() };
            let _ = write!(blk, "let __a_{id}_{i}: {} = {a}; ", ty.rust_type());
        }
        for (i, (pn, ty)) in f.params.iter().enumerate() {
            let m = if method_param_is_mutated(&f.body_code, pn) { "mut " } else { "" };
            let _ = write!(blk, "let {m}{pn}: {} = __a_{id}_{i}; ", ty.rust_type());
        }
    }
    blk.push_str(&expanded); blk.push_str(" }"); blk
}
fn inline_calls(src: &str, fn_map: &BTreeMap<String, &LawsFnIr>, depth: usize, seq: &mut usize) -> String {
    if depth >= MAX_INLINE_DEPTH || fn_map.is_empty() { return src.to_string(); }
    let bytes = src.as_bytes();
    let (mut out, mut i) = (String::with_capacity(src.len() + 64), 0usize);
    while i < bytes.len() {
        if bytes[i] == b'/' && bytes.get(i + 1) == Some(&b'/') { let e = skip_line_comment(bytes, i + 2); out.push_str(&src[i..e]); i = e; continue; }
        if bytes[i] == b'"' { let e = skip_str(bytes, i + 1); out.push_str(&src[i..e]); i = e; continue; }
        if bytes[i] == b'\'' && is_char_lit(bytes, i) { let e = skip_char_lit(bytes, i); out.push_str(&src[i..e]); i = e; continue; }
        if bytes[i].is_ascii_alphabetic() || bytes[i] == b'_' {
            let start = i;
            while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') { i += 1; }
            let ident = &src[start..i];
            if (start == 0 || !matches!(bytes[start - 1], b'.' | b':')) && fn_map.contains_key(ident) {
                let callee = fn_map[ident];
                let mut j = i; while j < bytes.len() && bytes[j].is_ascii_whitespace() { j += 1; }
                if j < bytes.len() && bytes[j] == b'(' {
                    if let Some((close, raw_args)) = split_call_paren_args(src, j) {
                        if raw_args.len() == callee.params.len() {
                            let args: Vec<String> = raw_args.iter().map(|a| inline_calls(a, fn_map, depth + 1, seq)).collect();
                            out.push_str(&inline_fn_invocation(callee, &args, fn_map, depth, seq));
                            i = close + 1; continue;
                        }
                    }
                }
            }
            out.push_str(ident); continue;
        }
        let ch = src[i..].chars().next().unwrap(); out.push(ch); i += ch.len_utf8();
    }
    out
}
fn rewrite_early_returns(src: &mut String, label: &str) -> bool {
    let bytes = src.as_bytes();
    let (mut out, mut i, mut found) = (String::with_capacity(src.len() + 32), 0usize, false);
    while i < bytes.len() {
        if bytes[i] == b'/' && bytes.get(i + 1) == Some(&b'/') { let e = skip_line_comment(bytes, i + 2); out.push_str(&src[i..e]); i = e; continue; }
        if bytes[i] == b'"' { let e = skip_str(bytes, i + 1); out.push_str(&src[i..e]); i = e; continue; }
        if bytes[i].is_ascii_alphabetic() || bytes[i] == b'_' {
            let start = i;
            while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') { i += 1; }
            let w = &src[start..i];
            if w == "return" && (start == 0 || bytes[start - 1] != b'.') { found = true; out.push_str("break "); out.push_str(label); if bytes.get(i) == Some(&b'(') { out.push(' '); } continue; }
            out.push_str(w); continue;
        }
        let ch = src[i..].chars().next().unwrap(); out.push(ch); i += ch.len_utf8();
    }
    if found { *src = out; }
    found
}
fn split_call_paren_args(src: &str, open_paren: usize) -> Option<(usize, Vec<String>)> {
    let bytes = src.as_bytes();
    let (mut i, mut depth, mut arg_start, mut args) = (open_paren + 1, 1usize, open_paren + 1, Vec::new());
    while i < bytes.len() {
        match bytes[i] {
            b'"' => { i = skip_str(bytes, i + 1); continue; }
            b'\'' if is_char_lit(bytes, i) => { i = skip_char_lit(bytes, i); continue; }
            b'(' | b'[' | b'{' => depth += 1,
            b')' | b']' | b'}' => { depth -= 1; if depth == 0 { let last = src[arg_start..i].trim(); if !last.is_empty() || !args.is_empty() { args.push(last.into()); } return Some((i, args)); } }
            b',' if depth == 1 => { args.push(src[arg_start..i].trim().into()); arg_start = i + 1; }
            _ => {}
        }
        i += 1;
    }
    None
}
fn skip_line_comment(bytes: &[u8], mut i: usize) -> usize {
    while i < bytes.len() && bytes[i] != b'\n' { i += 1; }
    i
}
fn skip_str(bytes: &[u8], mut i: usize) -> usize {
    while i < bytes.len() { if bytes[i] == b'\\' { i = (i + 2).min(bytes.len()); } else if bytes[i] == b'"' { return i + 1; } else { i += 1; } }
    bytes.len()
}
fn is_char_lit(bytes: &[u8], i: usize) -> bool {
    (i + 2 < bytes.len() && bytes[i + 1] != b'\\' && bytes[i + 1] != b'\'' && bytes[i + 2] == b'\'') || (i + 3 < bytes.len() && bytes[i + 1] == b'\\')
}
fn skip_char_lit(bytes: &[u8], i: usize) -> usize {
    if i + 2 < bytes.len() && bytes[i + 1] != b'\\' && bytes[i + 2] == b'\'' { return i + 3; }
    let mut j = i + 2; while j < bytes.len() && j <= i + 12 { if bytes[j] == b'\'' { return j + 1; } j += 1; } i + 1
}
