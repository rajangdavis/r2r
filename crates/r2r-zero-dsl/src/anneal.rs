#![forbid(unsafe_code)]
//! Profile v1 google/anneal bundle emission for Zero-Core units.
//!
//! Scalar IR metadata is mirrored as public scalar constants and a single
//! self-contained root re-checks the declarative invariants with zero outgoing
//! calls, so the anneal selected_unit scope captures exactly one MIR body.

use crate::ir::{crate_ident, to_screaming_snake_case, ZeroCoreIr, ZeroParam, ZeroType, ZeroValue};
use std::collections::BTreeSet;
use std::fmt::Write as _;

pub use crate::anneal_v2::{
    emit_zero_anneal_v2_bundle, has_v2_memory_constructs, ZERO_ANNEAL_V2_ROOT,
    ZERO_ANNEAL_V2_SPEC,
};
pub use r2r_core::anneal_emit::*;

/// Root function captured by the anneal selected_unit scope.
pub const ZERO_ANNEAL_ROOT: &str = "zero_core_scalar_valid";
/// Lean specification predicate name for the scalar root.
pub const ZERO_ANNEAL_SPEC: &str = "zeroCoreScalarValid";

/// Emit the complete Profile v1 scalar bundle for a Zero-Core unit.
pub fn emit_zero_anneal_bundle(ir: &ZeroCoreIr) -> AnnealBundle {
    let crate_name = crate_ident(&ir.name);
    let roots = vec![ZERO_ANNEAL_ROOT.to_string()];
    let (rust_source, checks) = emit_lib_rs(ir);
    let fuel = 512usize.saturating_add(checks.saturating_mul(64));
    let request_json = emit_request_json(&crate_name, &roots);
    AnnealBundle {
        unit_name: crate_name.clone(),
        crate_name,
        profile: AnnealProfile::V1Scalar,
        roots,
        rust_source,
        request_json,
        spec_lean: emit_scalar_spec_lean(ZERO_ANNEAL_SPEC),
        proof_lean: emit_scalar_proof_lean(ZERO_ANNEAL_SPEC, fuel),
        preflight_warnings: Vec::new(),
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum BoundKind {
    Unsigned,
    Signed,
}

impl BoundKind {
    fn of(ty: &ZeroType) -> Option<Self> {
        match ty {
            t if t.is_unsigned() => Some(Self::Unsigned),
            t if t.is_int() => Some(Self::Signed),
            _ => None,
        }
    }
    fn rust_ty(self) -> &'static str {
        if self == Self::Unsigned { "u64" } else { "i64" }
    }
    fn lit(self, v: i128) -> Option<String> {
        match self {
            Self::Unsigned => u64::try_from(v).ok().map(|n| format!("{n}u64")),
            Self::Signed => i64::try_from(v).ok().map(|n| format!("{n}i64")),
        }
    }
}

fn type_bound_lit(ty: &ZeroType, max: bool) -> Option<String> {
    let bound = if max { ty.max_i128()? } else { ty.min_i128()? };
    BoundKind::of(ty)?.lit(bound)
}

fn bound_tautology(ty: &ZeroType) -> (bool, bool) {
    match BoundKind::of(ty) {
        Some(BoundKind::Unsigned) => (true, ty.max_i128() == Some(i128::from(u64::MAX))),
        Some(BoundKind::Signed) => (
            ty.min_i128() == Some(i128::from(i64::MIN)),
            ty.max_i128() == Some(i128::from(i64::MAX)),
        ),
        None => (true, true),
    }
}

struct LibBuilder {
    meta: String,
    root: String,
    used: BTreeSet<String>,
    checks: usize,
}

impl LibBuilder {
    fn new() -> Self {
        Self {
            meta: String::new(),
            root: String::from("pub fn zero_core_scalar_valid() -> u64 {\n    let mut ok = true;\n"),
            used: BTreeSet::new(),
            checks: 0,
        }
    }
    fn name(&mut self, base: &str) -> String {
        let mut name = base.to_string();
        let mut n = 2usize;
        while self.used.contains(&name) {
            name = format!("{base}_{n}");
            n += 1;
        }
        self.used.insert(name.clone());
        name
    }
    fn const_expr(&mut self, rust_ty: &str, base: &str, lit: &str) -> String {
        let name = self.name(base);
        let _ = writeln!(self.meta, "pub const {name}: {rust_ty} = {lit};");
        name
    }
    fn check(&mut self, cond: &str) {
        let _ = writeln!(self.root, "    if {cond} {{ ok = false; }}");
        self.checks += 1;
    }
    fn fail(&mut self) {
        self.root.push_str("    ok = false;\n");
        self.checks += 1;
    }
}

fn check_type_bounds(b: &mut LibBuilder, ty: &ZeroType, name: &str, check_min: bool, check_max: bool) {
    let (lower_taut, upper_taut) = bound_tautology(ty);
    if check_min && !lower_taut {
        if let Some(t) = type_bound_lit(ty, false) {
            b.check(&format!("{name} < {t}"));
        }
    }
    if check_max && !upper_taut {
        if let Some(t) = type_bound_lit(ty, true) {
            b.check(&format!("{name} > {t}"));
        }
    }
}

fn emit_int_bounds(
    b: &mut LibBuilder,
    owner: &str,
    label: &str,
    ty: &ZeroType,
    min: Option<i128>,
    max: Option<i128>,
) -> (Option<String>, Option<String>) {
    let Some(kind) = BoundKind::of(ty) else { return (None, None) };
    let mut lower = None;
    if let Some(v) = min {
        match kind.lit(v) {
            Some(lit) => {
                let name = b.const_expr(kind.rust_ty(), &format!("{owner}_{label}_MIN"), &lit);
                check_type_bounds(b, ty, &name, true, max.is_none());
                lower = Some(name);
            }
            None => b.fail(),
        }
    }
    let mut upper = None;
    if let Some(v) = max {
        match kind.lit(v) {
            Some(lit) => {
                let name = b.const_expr(kind.rust_ty(), &format!("{owner}_{label}_MAX"), &lit);
                check_type_bounds(b, ty, &name, min.is_none(), true);
                upper = Some(name);
            }
            None => b.fail(),
        }
    }
    if let (Some(lo), Some(hi)) = (lower.as_deref(), upper.as_deref()) {
        b.check(&format!("{lo} > {hi}"));
    }
    (lower, upper)
}

fn emit_int_bounds_with_default(
    b: &mut LibBuilder,
    owner: &str,
    label: &str,
    ty: &ZeroType,
    min: Option<i128>,
    max: Option<i128>,
    default: Option<&ZeroValue>,
) {
    let Some(kind) = BoundKind::of(ty) else { return };
    let (lower, upper) = emit_int_bounds(b, owner, label, ty, min, max);
    if let Some(ZeroValue::Int(d)) = default {
        match kind.lit(*d) {
            Some(lit) => {
                let name = b.const_expr(kind.rust_ty(), &format!("{owner}_{label}_DEFAULT"), &lit);
                match (lower.as_deref(), upper.as_deref()) {
                    (Some(lo), Some(hi)) => b.check(&format!("{name} < {lo} || {name} > {hi}")),
                    (Some(lo), None) => {
                        b.check(&format!("{name} < {lo}"));
                        check_type_bounds(b, ty, &name, false, true);
                    }
                    (None, Some(hi)) => {
                        b.check(&format!("{name} > {hi}"));
                        check_type_bounds(b, ty, &name, true, false);
                    }
                    (None, None) => check_type_bounds(b, ty, &name, true, true),
                }
            }
            None => b.fail(),
        }
    }
}

fn emit_param_bounds(b: &mut LibBuilder, owner: &str, p: &ZeroParam) {
    let label = to_screaming_snake_case(&p.name);
    emit_int_bounds_with_default(b, owner, &label, &p.ty, p.min, p.max, None);
}

fn emit_lib_rs(ir: &ZeroCoreIr) -> (String, usize) {
    let mut b = LibBuilder::new();
    b.meta.push_str("// Scalar IR metadata mirrored from the Zero-Core specification.\n");
    for e in &ir.enums {
        let group = to_screaming_snake_case(&e.name);
        let count = b.const_expr(
            "u32",
            &format!("{group}_VARIANT_COUNT"),
            &format!("{}u32", e.variants.len()),
        );
        b.check(&format!("{count} < 1u32 || {count} > 4_096u32"));
    }
    for bf in &ir.bitflags {
        let group = to_screaming_snake_case(&bf.name);
        let count = b.const_expr(
            "u32",
            &format!("{group}_FLAG_COUNT"),
            &format!("{}u32", bf.flags.len()),
        );
        let mut mask: u64 = 0u64;
        for fl in &bf.flags {
            if fl.bit < 64 {
                mask |= 1u64 << fl.bit;
            }
        }
        let _ = b.const_expr("u64", &format!("{group}_ALL_MASK"), &format!("{mask}u64"));
        b.check(&format!("{count} < 1u32"));
        let mut_marker = if bf.flags.is_empty() { "" } else { "mut " };
        let _ = writeln!(b.root, "    {{\n        let {mut_marker}mask: u64 = 0u64;");
        for fl in &bf.flags {
            let label = to_screaming_snake_case(&fl.name);
            let bit = b.const_expr("u8", &format!("{group}_{label}_BIT"), &format!("{}u8", fl.bit));
            let _ = writeln!(
                b.root,
                "        if {bit} >= 64u8 {{ ok = false; }} else {{ let flag_bit = 1u64 << ({bit} & 63u8); if (mask & flag_bit) != 0u64 {{ ok = false; }} else {{ mask |= flag_bit; }} }}"
            );
            b.checks += 1;
        }
        b.root.push_str("        if (mask & !mask) != 0u64 { ok = false; }\n    }\n");
        b.checks += 1;
    }
    for st in &ir.states {
        let owner = to_screaming_snake_case(&st.name);
        for f in &st.fields {
            let label = to_screaming_snake_case(&f.name);
            emit_int_bounds_with_default(&mut b, &owner, &label, &f.ty, f.min, f.max, f.default.as_ref());
        }
    }
    let branches = ir
        .steps
        .iter()
        .map(|s| (format!("STEP_{}", to_screaming_snake_case(&s.name)), &s.params))
        .chain(
            ir.fns
                .iter()
                .map(|f| (format!("FN_{}", to_screaming_snake_case(&f.name)), &f.params)),
        );
    for (owner, params) in branches {
        for p in params {
            emit_param_bounds(&mut b, &owner, p);
        }
    }
    for law in &ir.laws {
        let owner = format!("LAW_{}", to_screaming_snake_case(&law.name));
        for q in &law.forall {
            let label = to_screaming_snake_case(&q.name);
            emit_int_bounds_with_default(&mut b, &owner, &label, &q.ty, q.min, q.max, None);
        }
    }
    b.root.push_str("    if ok { 1u64 } else { 0u64 }\n}\n");
    let mut out = String::from("#![no_std]\n#![forbid(unsafe_code)]\n\n");
    out.push_str(&b.meta);
    out.push('\n');
    out.push_str(SCALAR_HELPERS);
    out.push('\n');
    out.push_str(&b.root);
    (out, b.checks)
}

const SCALAR_HELPERS: &str = "\
pub fn valid_enum_tag(tag: u32, count: u32) -> bool { count >= 1u32 && count <= 4_096u32 && tag < count }
pub fn valid_bit_pos(bit: u8) -> bool { bit < 64u8 }
pub fn bitflags_roundtrip(raw: u64, all_mask: u64) -> bool { (raw & !all_mask) == 0u64 && (raw & all_mask) == raw }
pub fn in_i64_bounds(v: i64, lo: i64, hi: i64) -> bool { lo <= hi && lo <= v && v <= hi }
pub fn in_u64_bounds(v: u64, lo: u64, hi: u64) -> bool { lo <= hi && lo <= v && v <= hi }
";
