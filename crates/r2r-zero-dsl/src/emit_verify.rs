use crate::ir::{
    crate_ident, format_typed_int, to_pascal_case, to_snake_case, ZeroCoreIr, ZeroType,
};
use std::fmt::Write as _;

/// Emit the `#[cfg(kani)] mod kani_proofs { ... }` block embedded in `src/lib.rs`.
pub(crate) fn emit_kani_module(ir: &ZeroCoreIr) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "#[cfg(kani)]");
    let _ = writeln!(out, "mod kani_proofs {{");
    let _ = writeln!(out, "    use super::*;");
    let _ = writeln!(out);

    for en in &ir.enums {
        let fn_name = format!("kani_any_{}", to_snake_case(&en.name));
        let _ = writeln!(out, "    fn {fn_name}() -> {} {{", en.name);
        let _ = writeln!(
            out,
            "        // r2r-kani-assumption: {fn_name}: enum {} variant idx < {}",
            en.name,
            en.variants.len()
        );
        let _ = writeln!(out, "        let idx: usize = kani::any();");
        let _ = writeln!(out, "        kani::assume(idx < {});", en.variants.len());
        let _ = writeln!(out, "        match idx {{");
        for (i, v) in en.variants.iter().enumerate() {
            let vp = to_pascal_case(v);
            if i + 1 == en.variants.len() {
                let _ = writeln!(out, "            _ => {}::{vp},", en.name);
            } else {
                let _ = writeln!(out, "            {i} => {}::{vp},", en.name);
            }
        }
        let _ = writeln!(out, "        }}");
        let _ = writeln!(out, "    }}");
        let _ = writeln!(out);
    }

    for bf in &ir.bitflags {
        let fn_name = format!("kani_any_{}", to_snake_case(&bf.name));
        let _ = writeln!(out, "    fn {fn_name}() -> {} {{", bf.name);
        let _ = writeln!(
            out,
            "        // r2r-kani-assumption: {fn_name}: bitflags {} masked to {}::ALL.bits()",
            bf.name, bf.name
        );
        let _ = writeln!(out, "        {}::from_bits(kani::any::<u64>() & {}::ALL.bits())", bf.name, bf.name);
        let _ = writeln!(out, "    }}");
        let _ = writeln!(out);
    }

    for st in &ir.states {
        let fn_name = format!("kani_any_{}", to_snake_case(&st.name));
        let _ = writeln!(out, "    fn {fn_name}() -> {} {{", st.name);
        let _ = writeln!(
            out,
            "        // r2r-kani-assumption: {fn_name}: state {} assumes check_invariants()",
            st.name
        );
        let _ = writeln!(out, "        let s = {} {{", st.name);
        for f in &st.fields {
            let expr = kani_any_expr(ir, &f.ty);
            let _ = writeln!(out, "            {}: {expr},", f.name);
        }
        let _ = writeln!(out, "        }};");
        let _ = writeln!(out, "        kani::assume(s.check_invariants());");
        let _ = writeln!(out, "        s");
        let _ = writeln!(out, "    }}");
        let _ = writeln!(out);
    }

    for step in &ir.steps {
        let hname = format!("proof_step_{}_{}", to_snake_case(&step.state), to_snake_case(&step.name));
        let _ = writeln!(out, "    #[kani::proof]");
        let _ = writeln!(out, "    fn {hname}() {{");
        let _ = writeln!(
            out,
            "        // r2r-kani-assumption: {hname}::state: {} assumes check_invariants()",
            step.state
        );
        let _ = writeln!(out, "        let mut state = kani_any_{}();", to_snake_case(&step.state));
        let mut arg_names = Vec::new();
        for p in &step.params {
            emit_named_assumption(ir, &mut out, "        ", &hname, &p.name, &p.ty);
            let expr = kani_any_expr(ir, &p.ty);
            let _ = writeln!(out, "        let {}: {} = {expr};", p.name, p.ty.rust_type());
            emit_kani_bounds(&mut out, "        ", &hname, &p.name, &p.ty, p.min, p.max);
            arg_names.push(p.name.as_str());
        }
        let _ = writeln!(out, "        let _ = state.{}({});", step.name, arg_names.join(", "));
        let _ = writeln!(out, "        assert!(state.check_invariants());");
        let nv_msg = format!("non-vacuous kani harness {hname}");
        let _ = writeln!(out, "        kani::cover!(true, {nv_msg:?});");
        let _ = writeln!(out, "    }}");
        let _ = writeln!(out);
    }

    for law in &ir.laws {
        let hname = format!("proof_law_{}", to_snake_case(&law.name));
        let _ = writeln!(out, "    #[kani::proof]");
        let _ = writeln!(out, "    fn {hname}() {{");
        for f in &law.forall {
            emit_named_assumption(ir, &mut out, "        ", &hname, &f.name, &f.ty);
            let expr = kani_any_expr(ir, &f.ty);
            let _ = writeln!(out, "        let {}: {} = {expr};", f.name, f.ty.rust_type());
            emit_kani_bounds(&mut out, "        ", &hname, &f.name, &f.ty, f.min, f.max);
        }
        let blk_open = if law.body_rust.contains("'__zero_body") { "'__zero_body: {" } else { "{" };
        let _ = writeln!(out, "        let __holds: bool = {blk_open}");
        for line in law.body_rust.lines() {
            let _ = writeln!(out, "            {line}");
        }
        let _ = writeln!(out, "        }};");
        let _ = writeln!(out, "        assert!(__holds, \"law `{}` violated\");", law.name);
        let nv_msg = format!("non-vacuous kani harness {hname}");
        let _ = writeln!(out, "        kani::cover!(true, {nv_msg:?});");
        let _ = writeln!(out, "    }}");
        let _ = writeln!(out);
    }

    let _ = writeln!(out, "}}");
    out
}

fn emit_named_assumption(ir: &ZeroCoreIr, out: &mut String, indent: &str, harness: &str, var: &str, ty: &ZeroType) {
    if let ZeroType::Named(name) = ty {
        if let Some(en) = ir.enums.iter().find(|e| e.name == *name) {
            let _ = writeln!(
                out,
                "{indent}// r2r-kani-assumption: {harness}::{var}: enum {name} variant idx < {}",
                en.variants.len()
            );
        } else if ir.bitflags.iter().any(|b| b.name == *name) {
            let _ = writeln!(
                out,
                "{indent}// r2r-kani-assumption: {harness}::{var}: bitflags {name} masked to {name}::ALL.bits()"
            );
        } else if ir.states.iter().any(|s| s.name == *name) {
            let _ = writeln!(
                out,
                "{indent}// r2r-kani-assumption: {harness}::{var}: state {name} assumes check_invariants()"
            );
        }
    }
}

fn kani_any_expr(ir: &ZeroCoreIr, ty: &ZeroType) -> String {
    match ty {
        ZeroType::Named(name) => {
            if ir.enums.iter().any(|e| e.name == *name) || ir.bitflags.iter().any(|b| b.name == *name) || ir.states.iter().any(|s| s.name == *name) {
                format!("kani_any_{}()", to_snake_case(name))
            } else {
                format!("kani::any::<{name}>()")
            }
        }
        _ => format!("kani::any::<{}>()", ty.rust_type()),
    }
}

fn emit_kani_bounds(
    out: &mut String,
    indent: &str,
    harness: &str,
    var: &str,
    ty: &ZeroType,
    min: Option<i128>,
    max: Option<i128>,
) {
    let ty_label = ty.rust_type();
    if let Some(lo) = min {
        if ty.min_i128().map_or(true, |tlo| lo > tlo) {
            let _ = writeln!(out, "{indent}// r2r-kani-assumption: {harness}::{var}: {ty_label} bounded by min={lo}");
            let _ = writeln!(out, "{indent}kani::assume({var} >= {});", format_typed_int(lo, ty));
        }
    }
    if let Some(hi) = max {
        if ty.max_i128().map_or(true, |thi| hi < thi) {
            let _ = writeln!(out, "{indent}// r2r-kani-assumption: {harness}::{var}: {ty_label} bounded by max={hi}");
            let _ = writeln!(out, "{indent}kani::assume({var} <= {});", format_typed_int(hi, ty));
        }
    }
    match ty {
        ZeroType::F32 | ZeroType::F64 => {
            let _ = writeln!(out, "{indent}// r2r-kani-assumption: {harness}::{var}: {ty_label} is_finite()");
            let _ = writeln!(out, "{indent}kani::assume({var}.is_finite());");
        }
        ZeroType::Array(elem, _) if elem.is_float() => {
            let _ = writeln!(out, "{indent}// r2r-kani-assumption: {harness}::{var}: {ty_label} elements satisfy is_finite()");
            let _ = writeln!(out, "{indent}for __v in {var} {{ kani::assume(__v.is_finite()); }}");
        }
        _ => {}
    }
}

/// Emit standalone zero-dependency deterministic SplitMix64 property tests (`tests/laws.rs`).
pub(crate) fn emit_laws_test(ir: &ZeroCoreIr) -> String {
    let crate_id = crate_ident(&ir.name);
    let mut out = String::new();
    let _ = writeln!(out, "// Generated by r2r-zero-dsl — deterministic zero-dependency property tests.");
    let _ = writeln!(out, "#![allow(unused_parens)]");
    let _ = writeln!(out, "use {crate_id}::*;");
    let _ = writeln!(out);
    let _ = writeln!(out, "#[allow(dead_code)]");
    let _ = writeln!(out, "struct SplitMix64(u64);");
    let _ = writeln!(out);
    let _ = writeln!(out, "#[allow(dead_code)]");
    let _ = writeln!(out, "impl SplitMix64 {{");
    let _ = writeln!(out, "    fn new(seed: u64) -> Self {{ Self(seed) }}");
    let _ = writeln!(out, "    fn next_u64(&mut self) -> u64 {{");
    let _ = writeln!(out, "        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);");
    let _ = writeln!(out, "        let mut z = self.0;");
    let _ = writeln!(out, "        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);");
    let _ = writeln!(out, "        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);");
    let _ = writeln!(out, "        z ^ (z >> 31)");
    let _ = writeln!(out, "    }}");
    let _ = writeln!(out, "    fn gen_bool(&mut self) -> bool {{ (self.next_u64() & 1) == 1 }}");
    let _ = writeln!(out, "    fn gen_u64_range(&mut self, lo: u64, hi: u64) -> u64 {{");
    let _ = writeln!(out, "        if lo >= hi {{ return lo; }}");
    let _ = writeln!(out, "        let span = u128::from(hi) - u128::from(lo) + 1;");
    let _ = writeln!(out, "        lo + (u128::from(self.next_u64()) % span) as u64");
    let _ = writeln!(out, "    }}");
    let _ = writeln!(out, "    fn gen_i64_range(&mut self, lo: i64, hi: i64) -> i64 {{");
    let _ = writeln!(out, "        if lo >= hi {{ return lo; }}");
    let _ = writeln!(out, "        let span = (i128::from(hi) - i128::from(lo) + 1) as u128;");
    let _ = writeln!(out, "        (i128::from(lo) + (u128::from(self.next_u64()) % span) as i128) as i64");
    let _ = writeln!(out, "    }}");
    let _ = writeln!(out, "    fn gen_bytes<const N: usize>(&mut self) -> [u8; N] {{");
    let _ = writeln!(out, "        let mut buf = [0u8; N];");
    let _ = writeln!(out, "        for b in &mut buf {{ *b = (self.next_u64() & 0xff) as u8; }}");
    let _ = writeln!(out, "        buf");
    let _ = writeln!(out, "    }}");
    let _ = writeln!(out, "    fn gen_f64_unit(&mut self) -> f64 {{");
    let _ = writeln!(out, "        let u = (self.next_u64() >> 11) as f64 * (1.0 / ((1u64 << 53) as f64));");
    let _ = writeln!(out, "        (u * 200.0) - 100.0");
    let _ = writeln!(out, "    }}");
    let _ = writeln!(out, "    fn gen_f32_unit(&mut self) -> f32 {{ self.gen_f64_unit() as f32 }}");
    let _ = writeln!(out, "}}");
    let _ = writeln!(out);

    for st in &ir.states {
        let tname = format!("state_{}_initial_invariants_hold", to_snake_case(&st.name));
        let _ = writeln!(out, "#[test]");
        let _ = writeln!(out, "fn {tname}() {{");
        let _ = writeln!(out, "    let s = {}::new();", st.name);
        let _ = writeln!(out, "    assert!(s.check_invariants(), \"initial invariants failed for `{}`\");", st.name);
        let _ = writeln!(out, "}}");
        let _ = writeln!(out);
    }

    for (law_idx, law) in ir.laws.iter().enumerate() {
        let tname = format!("law_{}", to_snake_case(&law.name));
        let seed = 0x5A30_C0DE_0000_0001u64.wrapping_add(law_idx as u64);
        let _ = writeln!(out, "#[test]");
        let _ = writeln!(out, "fn {tname}() {{");
        if !law.forall.is_empty() {
            let _ = writeln!(out, "    let mut rng = SplitMix64::new(0x{seed:016x});");
        }
        let _ = writeln!(out, "    for __case in 0..{}u32 {{", law.cases);
        for f in &law.forall {
            let gen = rng_gen_expr(ir, &f.ty, f.min, f.max);
            let _ = writeln!(out, "        let {}: {} = {gen};", f.name, f.ty.rust_type());
        }
        let blk_open = if law.body_rust.contains("'__zero_body") { "'__zero_body: {" } else { "{" };
        let _ = writeln!(out, "        let __holds: bool = {blk_open}");
        for line in law.body_rust.lines() {
            let _ = writeln!(out, "            {line}");
        }
        let _ = writeln!(out, "        }};");
        let _ = writeln!(out, "        assert!(__holds, \"law `{}` failed on case {{__case}}\");", law.name);
        let _ = writeln!(out, "    }}");
        let _ = writeln!(out, "}}");
        let _ = writeln!(out);
    }

    out
}

fn rng_gen_expr(ir: &ZeroCoreIr, ty: &ZeroType, min: Option<i128>, max: Option<i128>) -> String {
    match ty {
        ZeroType::Bool => "rng.gen_bool()".to_string(),
        ZeroType::U8 => {
            let lo = min.unwrap_or(0) as u64;
            let hi = max.unwrap_or(i128::from(u8::MAX)) as u64;
            format!("rng.gen_u64_range({lo}u64, {hi}u64) as u8")
        }
        ZeroType::U16 => {
            let lo = min.unwrap_or(0) as u64;
            let hi = max.unwrap_or(i128::from(u16::MAX)) as u64;
            format!("rng.gen_u64_range({lo}u64, {hi}u64) as u16")
        }
        ZeroType::U32 => {
            let lo = min.unwrap_or(0) as u64;
            let hi = max.unwrap_or(i128::from(u32::MAX)) as u64;
            format!("rng.gen_u64_range({lo}u64, {hi}u64) as u32")
        }
        ZeroType::U64 => {
            let (lo, hi) = match (min, max) {
                (Some(a), Some(b)) => (a as u64, b as u64),
                (Some(a), None) => (a as u64, (a as u64).saturating_add(1_000_000)),
                (None, Some(b)) => ((b as u64).saturating_sub(1_000_000), b as u64),
                (None, None) => (0u64, 1_000_000u64),
            };
            format!("rng.gen_u64_range({lo}u64, {hi}u64)")
        }
        ZeroType::Usize => {
            let (lo, hi) = match (min, max) {
                (Some(a), Some(b)) => (a as u64, b as u64),
                (Some(a), None) => (a as u64, (a as u64).saturating_add(10_000)),
                (None, Some(b)) => ((b as u64).saturating_sub(10_000), b as u64),
                (None, None) => (0u64, 10_000u64),
            };
            format!("rng.gen_u64_range({lo}u64, {hi}u64) as usize")
        }
        ZeroType::I32 => {
            let (lo, hi) = match (min, max) {
                (Some(a), Some(b)) => (a as i64, b as i64),
                (Some(a), None) => (a as i64, (a as i64).saturating_add(10_000).min(i64::from(i32::MAX))),
                (None, Some(b)) => ((b as i64).saturating_sub(10_000).max(i64::from(i32::MIN)), b as i64),
                (None, None) => (-10_000i64, 10_000i64),
            };
            let lo_s = format_typed_int(i128::from(lo), &ZeroType::I64);
            let hi_s = format_typed_int(i128::from(hi), &ZeroType::I64);
            format!("rng.gen_i64_range({lo_s}, {hi_s}) as i32")
        }
        ZeroType::I64 => {
            let (lo, hi) = match (min, max) {
                (Some(a), Some(b)) => (a, b),
                (Some(a), None) => (a, a.saturating_add(1_000_000).min(i128::from(i64::MAX))),
                (None, Some(b)) => (b.saturating_sub(1_000_000).max(i128::from(i64::MIN)), b),
                (None, None) => (-1_000_000i128, 1_000_000i128),
            };
            let lo_s = format_typed_int(lo, &ZeroType::I64);
            let hi_s = format_typed_int(hi, &ZeroType::I64);
            format!("rng.gen_i64_range({lo_s}, {hi_s})")
        }
        ZeroType::F32 => "rng.gen_f32_unit()".to_string(),
        ZeroType::F64 => "rng.gen_f64_unit()".to_string(),
        ZeroType::Bytes(n) => format!("rng.gen_bytes::<{n}>()"),
        ZeroType::SecretBytes(n) => format!("R2rZeroSecretBytes::new(rng.gen_bytes::<{n}>())"),
        ZeroType::Array(elem, _) => {
            let elem_gen = rng_gen_expr(ir, elem, None, None);
            format!(
                "{{ let mut __a = {}; for __e in &mut __a {{ *__e = {elem_gen}; }} __a }}",
                ty.default_rust_expr_with(&ir.enums, &ir.bitflags)
            )
        }
        ZeroType::Named(name) => {
            if let Some(en) = ir.enums.iter().find(|e| e.name == *name) {
                let mut arms = String::new();
                for (i, v) in en.variants.iter().enumerate() {
                    let vp = to_pascal_case(v);
                    if i + 1 == en.variants.len() {
                        let _ = write!(arms, "_ => {name}::{vp}");
                    } else {
                        let _ = write!(arms, "{i} => {name}::{vp}, ");
                    }
                }
                format!("match rng.gen_u64_range(0, {}u64) {{ {arms} }}", en.variants.len().saturating_sub(1))
            } else if ir.bitflags.iter().any(|b| b.name == *name) {
                format!("{name}::from_bits(rng.next_u64() & {name}::ALL.bits())")
            } else {
                format!("{name}::new()")
            }
        }
    }
}
