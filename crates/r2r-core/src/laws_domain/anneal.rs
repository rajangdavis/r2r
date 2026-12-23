//! Pure AST Lean 4 / `cargo-anneal` eligibility classification.
//!
//! Classifies lowered Ruby `def` functions into `V1Scalar`, `V2Memory`, or
//! `ProptestKaniOnly` and propagates recursion / helper eligibility across
//! `used_helpers`.

use super::ir::{is_scalar_only_struct, AnnealEligibility, LawsFnIr, LawsUnitIr};
use crate::type_defs::StructSpec;
use crate::types::{ScalarType, Type};
use std::collections::{BTreeMap, BTreeSet};

const BANNED_LEAN_BODY_TOKENS: &[&str] = &[
    "std::", ".to_string(", ".to_vec(", "Vec::", "String::", "BTreeMap", "HashMap",
    "format!(", "panic!(", ".unwrap(", ".expect(", "todo!(", "unimplemented!(",
    "unreachable!(", ".iter(", ".into_iter(", "f32", "f64", "*const", "*mut",
];

fn is_v1_scalar_type(ty: &Type) -> bool {
    matches!(ty, Type::Scalar(ScalarType::I32 | ScalarType::I64 | ScalarType::Bool))
}

fn is_v2_type(ty: &Type, structs: &[StructSpec]) -> bool {
    is_v1_scalar_type(ty)
        || matches!(ty, Type::Struct(n) if structs.iter().any(|s| s.name == *n && is_scalar_only_struct(s)))
}

fn has_unary_ref(src: &str) -> bool {
    if src.contains("&mut ") {
        return true;
    }
    let bytes = src.as_bytes();
    for (i, &b) in bytes.iter().enumerate() {
        if b != b'&' || bytes.get(i + 1) == Some(&b'&') || (i > 0 && bytes[i - 1] == b'&') {
            continue;
        }
        let next = bytes.get(i + 1).copied();
        let prev = src[..i].trim_end().as_bytes().last().copied();
        let imm = matches!(next, Some(c) if c.is_ascii_alphanumeric() || c == b'_' || c == b'[' || c == b'\'');
        let unary = matches!(prev, None | Some(b'(' | b',' | b':' | b'=' | b'{' | b'[' | b'!' | b'>'));
        let rest = src[i + 1..].trim_start().chars().next();
        if imm || (unary && matches!(rest, Some(c) if c.is_ascii_alphanumeric() || c == '_' || c == '[' || c == '\'')) {
            return true;
        }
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
        return AnnealEligibility::ProptestKaniOnly(
            "uses stdlib runtime helpers or regexes (Proptest + Kani only; not claimed for Lean 4)".to_string(),
        );
    }
    let mut bad: Vec<String> = f
        .params
        .iter()
        .filter(|(_, t)| !is_v2_type(t, structs))
        .map(|(_, t)| t.rust_type())
        .collect();
    if !is_v2_type(&f.returns, structs) {
        bad.push(f.returns.rust_type());
    }
    if !bad.is_empty() {
        bad.sort();
        bad.dedup();
        return AnnealEligibility::ProptestKaniOnly(format!(
            "uses non-Lean type(s) {} — verified by Proptest + Kani only, not claimed for Lean 4",
            bad.join(", ")
        ));
    }
    if let Some(tok) = find_banned_token(&f.body_code) {
        return AnnealEligibility::ProptestKaniOnly(format!(
            "body uses `{tok}` — verified by Proptest + Kani only, not claimed for Lean 4"
        ));
    }
    let v1_sig = f.params.iter().all(|(_, t)| is_v1_scalar_type(t)) && is_v1_scalar_type(&f.returns);
    if v1_sig && !has_unary_ref(&f.body_code) {
        AnnealEligibility::V1Scalar
    } else {
        AnnealEligibility::V2Memory
    }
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
        if !changed {
            break;
        }
    }
}

/// Returns `true` when at least one `def` is Profile v1 (`V1Scalar`) Lean-eligible.
pub fn has_v1_lean_roots(ir: &LawsUnitIr) -> bool {
    ir.fns.iter().any(|f| f.eligibility.is_v1())
}

/// Returns `true` when `ir` has Profile v2 (`V2Memory`) scalar-struct or memory-safe constructs.
pub fn has_v2_memory_constructs(ir: &LawsUnitIr) -> bool {
    ir.fns.iter().any(|f| f.eligibility.is_v2())
        || (ir.structs.iter().any(is_scalar_only_struct) && ir.fns.iter().any(|f| f.eligibility.is_lean_eligible()))
}
