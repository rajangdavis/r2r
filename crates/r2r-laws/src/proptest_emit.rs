//! Deterministic Rust `proptest` module emitter from dialect-neutral `LawSpec`s.

use crate::witness::{fnv1a64_seed, FieldBounds, LawSpec, LawType};
use std::fmt::Write as _;

/// Emit a standalone deterministic Rust `proptest` test module for `specs`.
///
/// Each law seeds `proptest::test_runner::TestRng` deterministically from
/// `fnv1a64_seed(&spec.law_name)` (optionally overridden by `seed_env` when
/// non-empty) and asserts `cases_tested > 0` for non-vacuity.
pub fn emit_proptest_suite(unit_name: &str, seed_env: &str, specs: &[LawSpec]) -> String {
    let mod_name = format!("proptest_{}", sanitize_ident(unit_name));
    let mut out = String::new();
    let _ = writeln!(out, "#[cfg(test)]");
    let _ = writeln!(out, "pub mod {mod_name} {{");
    let _ = writeln!(out, "    #[allow(unused_imports)]");
    let _ = writeln!(out, "    use proptest::strategy::Strategy as _;");
    let _ = writeln!(out, "    #[allow(unused_imports)]");
    let _ = writeln!(out, "    use proptest::test_runner::{{Config, RngAlgorithm, TestRng, TestRunner}};");
    let _ = writeln!(out, "    #[allow(unused_imports)]");
    let _ = writeln!(out, "    use std::sync::atomic::{{AtomicU64, Ordering}};");
    let _ = writeln!(out);
    let _ = writeln!(out, "    #[allow(dead_code)]");
    let _ = writeln!(out, "    fn deterministic_seed_bytes(default_seed: u64, env_var: &str) -> [u8; 32] {{");
    let _ = writeln!(out, "        let seed = if !env_var.is_empty() {{");
    let _ = writeln!(out, "            std::env::var(env_var).ok().and_then(|v| v.trim().parse::<u64>().ok()).unwrap_or(default_seed)");
    let _ = writeln!(out, "        }} else {{");
    let _ = writeln!(out, "            default_seed");
    let _ = writeln!(out, "        }};");
    let _ = writeln!(out, "        let b = seed.to_le_bytes();");
    let _ = writeln!(out, "        let mut out = [0u8; 32];");
    let _ = writeln!(out, "        let mut i = 0usize;");
    let _ = writeln!(out, "        while i < 32 {{");
    let _ = writeln!(out, "            out[i] = b[i % 8];");
    let _ = writeln!(out, "            i += 1;");
    let _ = writeln!(out, "        }}");
    let _ = writeln!(out, "        out");
    let _ = writeln!(out, "    }}");

    for spec in specs {
        let fn_name = sanitize_ident(&spec.fn_name);
        let default_seed = fnv1a64_seed(&spec.law_name);
        let cases = spec.cases.min(u64::from(u32::MAX)) as u32;
        let _ = writeln!(out);
        let _ = writeln!(out, "    #[test]");
        let _ = writeln!(out, "    pub fn {fn_name}() {{");
        let _ = writeln!(out, "        let target_cases: u32 = {cases}u32;");
        let vac_msg = format!("vacuous law {}: cases must be > 0", spec.law_name);
        let _ = writeln!(out, "        assert!(target_cases > 0, {vac_msg:?});");
        let _ = writeln!(
            out,
            "        let seed_bytes = deterministic_seed_bytes(0x{default_seed:016x}u64, {:?});",
            seed_env
        );
        let _ = writeln!(out, "        let rng = TestRng::from_seed(RngAlgorithm::ChaCha, &seed_bytes);");
        let _ = writeln!(out, "        let mut runner = TestRunner::new_with_rng(Config::with_cases(target_cases), rng);");
        let _ = writeln!(out, "        let cases_tested = AtomicU64::new(0);");

        let (strat_expr, pat_expr) = build_tuple_strategy(spec);
        let _ = writeln!(out, "        let strategy = {strat_expr};");
        let _ = writeln!(out, "        runner.run(&strategy, |{pat_expr}| {{");
        let _ = writeln!(out, "            cases_tested.fetch_add(1, Ordering::Relaxed);");
        for line in spec.body_rust.lines() {
            if line.trim().is_empty() {
                let _ = writeln!(out);
            } else {
                let _ = writeln!(out, "            {line}");
            }
        }
        let _ = writeln!(out, "            Ok(())");
        let _ = writeln!(out, "        }}).expect(\"proptest law failed\");");
        let nv_msg = format!("non-vacuous law {} ran 0 cases", spec.law_name);
        let _ = writeln!(out, "        assert!(cases_tested.load(Ordering::Relaxed) > 0, {nv_msg:?});");
        let _ = writeln!(out, "    }}");
    }

    let _ = writeln!(out, "}}");
    out
}

fn build_tuple_strategy(spec: &LawSpec) -> (String, String) {
    if spec.params.is_empty() {
        return ("proptest::strategy::Just(())".to_string(), "()".to_string());
    }
    if spec.params.len() == 1 {
        let p = &spec.params[0];
        let s = strategy_for_type(&p.ty, &p.bounds);
        return (s, sanitize_ident(&p.name));
    }
    let strats: Vec<String> = spec
        .params
        .iter()
        .map(|p| strategy_for_type(&p.ty, &p.bounds))
        .collect();
    let names: Vec<String> = spec
        .params
        .iter()
        .map(|p| sanitize_ident(&p.name))
        .collect();
    (format!("({})", strats.join(", ")), format!("({})", names.join(", ")))
}

fn strategy_for_type(ty: &LawType, bounds: &FieldBounds) -> String {
    match ty {
        LawType::I32 => {
            let lo = bounds.min.unwrap_or(-10_000).clamp(i64::from(i32::MIN), i64::from(i32::MAX)) as i32;
            let hi = bounds.max.unwrap_or(10_000).clamp(i64::from(i32::MIN), i64::from(i32::MAX)) as i32;
            let (lo, hi) = if lo <= hi { (lo, hi) } else { (hi, lo) };
            format!("{lo}i32..={hi}i32")
        }
        LawType::I64 => {
            let lo = bounds.min.unwrap_or(-100_000);
            let hi = bounds.max.unwrap_or(100_000);
            let (lo, hi) = if lo <= hi { (lo, hi) } else { (hi, lo) };
            format!("{lo}i64..={hi}i64")
        }
        LawType::U32 => {
            let lo = bounds.min.unwrap_or(0).clamp(0, i64::from(u32::MAX)) as u32;
            let hi = bounds.max.unwrap_or(10_000).clamp(0, i64::from(u32::MAX)) as u32;
            let (lo, hi) = if lo <= hi { (lo, hi) } else { (hi, lo) };
            format!("{lo}u32..={hi}u32")
        }
        LawType::U64 => {
            let lo = bounds.min.unwrap_or(0).max(0) as u64;
            let hi = bounds.max.unwrap_or(100_000).max(0) as u64;
            let (lo, hi) = if lo <= hi { (lo, hi) } else { (hi, lo) };
            format!("{lo}u64..={hi}u64")
        }
        LawType::F64 => {
            let lo = bounds.min_f64.filter(|v| v.is_finite()).unwrap_or(-1_000.0);
            let hi = bounds.max_f64.filter(|v| v.is_finite()).unwrap_or(1_000.0);
            let (lo, hi) = if lo <= hi { (lo, hi) } else { (hi, lo) };
            format!("{lo:?}f64..={hi:?}f64")
        }
        LawType::Bool => "proptest::bool::ANY".to_string(),
        LawType::String => {
            if !bounds.enum_values.is_empty() {
                let vals: Vec<String> = bounds
                    .enum_values
                    .iter()
                    .map(|v| format!("String::from({v:?})"))
                    .collect();
                format!("proptest::sample::select(vec![{}])", vals.join(", "))
            } else {
                let lo = bounds.min_len.unwrap_or(0);
                let hi = bounds.max_len.unwrap_or(32).max(lo);
                format!(
                    "proptest::collection::vec(b'a'..=b'z', {lo}usize..={hi}usize).prop_map(|bytes| String::from_utf8(bytes).unwrap_or_default())"
                )
            }
        }
        LawType::List(inner) => {
            let lo = bounds.min_len.unwrap_or(0);
            let hi = bounds.max_len.unwrap_or(8).max(lo);
            let inner_strat = strategy_for_type(inner, &FieldBounds::default());
            format!("proptest::collection::vec({inner_strat}, {lo}usize..={hi}usize)")
        }
    }
}

fn sanitize_ident(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() || ch == '_' {
            out.push(ch);
        } else {
            out.push('_');
        }
    }
    if out.is_empty() || out.as_bytes()[0].is_ascii_digit() {
        format!("law_{out}")
    } else {
        out
    }
}
