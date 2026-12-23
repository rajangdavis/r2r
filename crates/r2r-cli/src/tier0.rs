use crate::runtime::read_source_file;
use r2r_core::{DomainRegistry, ReflectionTable};
use r2r_ir::{eval_module_laws, ir_digest, EvalConfig, ModuleLawReport, DEFAULT_LAW_SEED};
use r2r_zero_dsl::ir::{crate_ident, format_typed_int, to_pascal_case, ZeroCoreIr, ZeroType};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

static DIFF_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

struct TempDirGuard(PathBuf);
impl TempDirGuard {
    fn new(prefix: &str) -> Result<Self, String> {
        let n = DIFF_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("{prefix}_{}_{n}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir)
            .map_err(|e| format!("failed to create temp dir '{}': {e}", dir.display()))?;
        Ok(Self(dir))
    }
}
impl Drop for TempDirGuard {
    fn drop(&mut self) { let _ = fs::remove_dir_all(&self.0); }
}

fn parse_seed_opt(raw: &str) -> Result<u64, String> {
    let clean = raw.trim().replace('_', "");
    if clean.is_empty() { return Ok(DEFAULT_LAW_SEED); }
    let parsed = match clean.strip_prefix("0x").or_else(|| clean.strip_prefix("0X")) {
        Some(hex) => u64::from_str_radix(hex, 16),
        None => clean.parse::<u64>(),
    };
    parsed.map_err(|_| format!("invalid --seed '{raw}': expected unsigned decimal or 0x hex u64"))
}

fn parse_cases_opt(raw: &str) -> Result<Option<u32>, String> {
    let clean = raw.trim().replace('_', "");
    if clean.is_empty() { return Ok(None); }
    let n = clean.parse::<u32>()
        .map_err(|_| format!("invalid --cases '{raw}': expected positive u32"))?;
    if n == 0 {
        return Err("invalid --cases '0': must be >= 1 (vacuous-truth guard)".to_string());
    }
    Ok(Some(n))
}

fn parse_fuel_opt(raw: &str) -> Result<u64, String> {
    let clean = raw.trim().replace('_', "");
    if clean.is_empty() { return Ok(EvalConfig::default().fuel); }
    let n = clean.parse::<u64>()
        .map_err(|_| format!("invalid --fuel '{raw}': expected positive u64"))?;
    if n == 0 { return Err("invalid --fuel '0': must be >= 1".to_string()); }
    Ok(n)
}

fn ensure_core_domain(file: &str, src: &str) -> Result<(), String> {
    match DomainRegistry::detect_root(src).map_err(|e| e.to_string())?.as_deref() {
        Some("core") => Ok(()),
        Some(other) => Err(format!(
            "Tier-0 IR evaluation currently supports the 'core' ('r2r-zero-dsl') pilot domain; '{file}' uses root keyword '{other}'"
        )),
        None => Err(format!(
            "could not detect DSL root keyword in '{file}'; Tier-0 IR evaluation currently supports the 'core' ('r2r-zero-dsl') pilot domain"
        )),
    }
}

fn fmt_elapsed(us: u64) -> String {
    if us >= 1_000 { format!("{:.2} ms", us as f64 / 1_000.0) } else { format!("{us} us") }
}

fn fmt_arg_pairs(args: &[(String, String)]) -> String {
    if args.is_empty() {
        "(none)".to_string()
    } else {
        args.iter().map(|(k, v)| format!("{k} = {v}")).collect::<Vec<_>>().join(", ")
    }
}

#[derive(Serialize)]
struct LawJson<'a> {
    file: &'a str,
    passed: bool,
    ir_sha256: &'a str,
    canonical_bytes: usize,
    seed_hex: &'a str,
    fuel: u64,
    cache_hits: usize,
    cache_misses: usize,
    regressions_executed: usize,
    regressions_passed: usize,
    #[serde(skip_serializing_if = "crate::regressions::no_failures")]
    regression_failures: &'a [crate::regressions::RegressionFailure],
    report: &'a ModuleLawReport,
}

pub fn run_law(
    file: &str,
    seed_opt: &str,
    cases_opt: &str,
    fuel_opt: &str,
    format: &str,
    no_cache: bool,
) -> Result<String, String> {
    let seed = parse_seed_opt(seed_opt)?;
    let cases_override = parse_cases_opt(cases_opt)?;
    let fuel = parse_fuel_opt(fuel_opt)?;
    let src = read_source_file(file)?;
    let root_kw = DomainRegistry::detect_root(&src).map_err(|e| e.to_string())?;
    if matches!(root_kw.as_deref(), Some("slm" | "dsp")) {
        #[cfg(feature = "full")]
        match root_kw.as_deref() {
            Some("slm") => {
                let ir = r2r_slm::compile(file, &src).map_err(|e| e.to_string())?;
                let report = r2r_slm::laws::eval_slm_laws(&ir);
                let output = r2r_slm::laws::format_slm_law_report(file, &report, format)?;
                return if report.passed { Ok(output) } else { Err(output) };
            }
            Some("dsp") => {
                let ir = r2r_dsp::compile(file, &src).map_err(|e| e.to_string())?;
                let report = r2r_dsp::laws::eval_dsp_laws(&ir, seed, cases_override.map(|c| c as usize));
                let output = r2r_dsp::laws::format_dsp_law_report(file, &report, format)?;
                return if report.passed { Ok(output) } else { Err(output) };
            }
            _ => {}
        }
        #[cfg(not(feature = "full"))]
        {
            let _ = (seed, cases_override, format, no_cache);
            return Err(format!("domain `{}` requires the `full` feature of `r2r-cli`", root_kw.as_deref().unwrap_or("unknown")));
        }
    }
    ensure_core_domain(file, &src)?;

    let ir_module = r2r_zero_dsl::lower_to_ir(file, &src).map_err(|e| e.to_string())?;
    let digest = ir_digest(&ir_module);
    let cfg = EvalConfig { fuel, ..EvalConfig::default() };
    let cached = crate::proof_cache::eval_module_laws_cached(
        std::path::Path::new(file), &ir_module, seed, cases_override, &cfg, no_cache,
    );
    let report = cached.report;
    let reg_report = crate::regressions::run_law_regressions(file, &ir_module, fuel)?;
    let overall_passed = report.passed && reg_report.all_passed();
    let seed_hex = format!("0x{seed:016x}");

    let output = if format == "json" {
        serde_json::to_string_pretty(&LawJson {
            file, passed: overall_passed, ir_sha256: &digest.sha256,
            canonical_bytes: digest.canonical_bytes, seed_hex: &seed_hex, fuel,
            cache_hits: cached.cache_hits, cache_misses: cached.cache_misses,
            regressions_executed: reg_report.regressions_executed,
            regressions_passed: reg_report.regressions_passed,
            regression_failures: &reg_report.failures,
            report: &report,
        }).map_err(|e| format!("failed to serialize law JSON: {e}"))?
    } else {
        let mut out = String::new();
        let status = if overall_passed { "PASS" } else { "FAIL" };
        let short_hash = &digest.sha256[..digest.sha256.len().min(16)];
        let _ = writeln!(out, "tier0 law  {}  [{status}]\n  file:      {file}\n  ir_sha256: {short_hash} ({} bytes)\n  seed:      {seed_hex}  fuel: {fuel}  elapsed: {}  cache: {}/{} hits",
            report.module_name, digest.canonical_bytes, fmt_elapsed(report.elapsed_us), cached.cache_hits, report.laws.len());
        let st_pass = report.states_checked.iter().filter(|s| s.passed).count();
        let _ = writeln!(out, "states ({st_pass}/{}):", report.states_checked.len());
        for st in &report.states_checked {
            if st.passed {
                let _ = writeln!(out, "  [PASS] {}", st.state_name);
            } else {
                let _ = writeln!(out, "  [FAIL] {}: {}", st.state_name, st.error.as_deref().unwrap_or("initial invariants failed"));
            }
        }
        let law_pass = report.laws.iter().filter(|l| l.passed).count();
        let _ = writeln!(out, "laws ({law_pass}/{}, {} cases):", report.laws.len(), report.total_cases);
        for law in &report.laws {
            if law.passed {
                let _ = writeln!(out, "  [PASS] {} ({} cases, {})", law.name, law.cases_tested, fmt_elapsed(law.elapsed_us));
            } else if let Some(fail) = &law.failure {
                let _ = writeln!(out, "  [FAIL] {} (case #{}, {} tested, {})", law.name, fail.case_index, law.cases_tested, fmt_elapsed(law.elapsed_us));
                if let Some(err) = &fail.error { let _ = writeln!(out, "    error:     {err}"); }
                let _ = writeln!(out, "    shrunk ({} steps): {}\n    original:  {}\n    reproduce: r2r law {file} --seed {seed_hex}",
                    fail.shrink_steps, fmt_arg_pairs(&fail.shrunk_args), fmt_arg_pairs(&fail.original_args));
            }
        }
        if reg_report.regressions_executed > 0 {
            let _ = writeln!(out, "regressions ({}/{}):", reg_report.regressions_passed, reg_report.regressions_executed);
            for rf in &reg_report.failures {
                let _ = writeln!(out, "  [FAIL] {} (seed={}): {}", rf.seed_path, rf.seed_hex, rf.reason);
            }
        }
        out.trim_end().to_string()
    };

    if overall_passed { Ok(output) } else { Err(output) }
}

#[derive(Serialize)]
struct DiffStateParity { state_name: String, tier0_passed: bool, tier1_passed: bool, matched: bool }

#[derive(Serialize)]
struct DiffLawParity {
    name: String,
    cases_checked: u32,
    tier0_passed: bool,
    tier1_passed: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    tier0_fail_case: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    tier1_fail_case: Option<u32>,
    matched: bool,
}

#[derive(Serialize)]
struct DiffVerifyJson<'a> {
    equivalent: bool,
    all_laws_passed: bool,
    file: &'a str,
    module_name: &'a str,
    ir_sha256: &'a str,
    canonical_bytes: usize,
    seed_hex: &'a str,
    cases_checked: u64,
    states: Vec<DiffStateParity>,
    laws: Vec<DiffLawParity>,
    divergences: Vec<String>,
    elapsed_ms: u64,
}

fn run_cmd_checked(cmd: &mut Command, label: &str) -> Result<String, String> {
    let out = cmd.output().map_err(|e| format!("failed to spawn {label}: {e}"))?;
    if !out.status.success() {
        return Err(format!("{label} failed:\n{}", String::from_utf8_lossy(&out.stderr)));
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

pub fn run_verify_diff(
    target: &str,
    seed_opt: &str,
    cases_opt: &str,
    format: &str,
) -> Result<String, String> {
    let t0 = Instant::now();
    let seed = parse_seed_opt(seed_opt)?;
    let cases_override = parse_cases_opt(cases_opt)?;
    let src = read_source_file(target)?;
    ensure_core_domain(target, &src)?;

    let zero_ir = r2r_zero_dsl::compile(target, &src).map_err(|e| e.to_string())?;
    let ir_module = r2r_zero_dsl::lower_ir_from_parts(&zero_ir, target, &src).map_err(|e| e.to_string())?;
    let digest = ir_digest(&ir_module);
    let t0_report = eval_module_laws(&ir_module, seed, cases_override, &EvalConfig::default());

    let files = r2r_zero_dsl::emit_files(&zero_ir);
    let lib_rs = files.get("src/lib.rs").ok_or("r2r-zero-dsl did not emit src/lib.rs")?;
    let crate_id = crate_ident(&zero_ir.name);
    let runner_rs = generate_tier1_diff_runner(&zero_ir, &crate_id, seed, cases_override);

    let tmp = TempDirGuard::new("r2r_verify_diff")?;
    let (lib_path, rlib_path, runner_path, bin_path) = (
        tmp.0.join("lib.rs"),
        tmp.0.join(format!("lib{crate_id}.rlib")),
        tmp.0.join("diff_runner.rs"),
        tmp.0.join("diff_runner"),
    );
    fs::write(&lib_path, lib_rs).map_err(|e| format!("failed to write temp lib.rs: {e}"))?;
    fs::write(&runner_path, &runner_rs).map_err(|e| format!("failed to write temp diff_runner.rs: {e}"))?;

    run_cmd_checked(
        Command::new("rustc")
            .args(["--edition", "2021", "--crate-type", "lib", "--crate-name", &crate_id,
                   "-C", "overflow-checks=on", "--check-cfg=cfg(kani)"])
            .arg(&lib_path).arg("-o").arg(&rlib_path),
        "Tier-1 rustc lib compilation",
    )?;
    run_cmd_checked(
        Command::new("rustc")
            .args(["--edition", "2021", "-C", "overflow-checks=on", "--extern"])
            .arg(format!("{crate_id}={}", rlib_path.display()))
            .arg(&runner_path).arg("-o").arg(&bin_path),
        "Tier-1 rustc runner compilation",
    )?;
    let stdout = run_cmd_checked(&mut Command::new(&bin_path), "Tier-1 diff runner")?;

    let (mut t1_states, mut t1_laws) = (BTreeMap::<String, bool>::new(), BTreeMap::<String, (bool, Option<u32>)>::new());
    for line in stdout.lines() {
        let cols: Vec<&str> = line.split('\t').collect();
        match cols.as_slice() {
            ["STATE", name, status] => { t1_states.insert((*name).into(), *status == "PASS"); }
            ["LAW", name, "PASS", _] => { t1_laws.insert((*name).into(), (true, None)); }
            ["LAW", name, "FAIL", idx, _] => { t1_laws.insert((*name).into(), (false, idx.parse::<u32>().ok())); }
            _ => {}
        }
    }

    let mut divergences = Vec::new();
    let state_rows: Vec<DiffStateParity> = t0_report.states_checked.iter().map(|st| {
        let t1_pass = t1_states.get(&st.state_name).copied().unwrap_or(false);
        let matched = st.passed == t1_pass;
        if !matched { divergences.push(format!("state '{}': tier0={} vs tier1={}", st.state_name, st.passed, t1_pass)); }
        DiffStateParity { state_name: st.state_name.clone(), tier0_passed: st.passed, tier1_passed: t1_pass, matched }
    }).collect();

    let law_rows: Vec<DiffLawParity> = t0_report.laws.iter().map(|law| {
        let t0_fail_case = law.failure.as_ref().map(|f| f.case_index);
        let (t1_pass, t1_fail_case) = t1_laws.get(&law.name).copied().unwrap_or((false, None));
        let matched = law.passed == t1_pass && (law.passed || t0_fail_case == t1_fail_case);
        if !matched {
            divergences.push(format!(
                "law '{}': tier0=(passed={}, fail_case={:?}) vs tier1=(passed={}, fail_case={:?})",
                law.name, law.passed, t0_fail_case, t1_pass, t1_fail_case
            ));
        }
        DiffLawParity {
            name: law.name.clone(), cases_checked: law.cases_tested, tier0_passed: law.passed,
            tier1_passed: t1_pass, tier0_fail_case: t0_fail_case, tier1_fail_case: t1_fail_case, matched,
        }
    }).collect();

    let equivalent = divergences.is_empty();
    let seed_hex = format!("0x{seed:016x}");
    let elapsed_ms = t0.elapsed().as_millis() as u64;

    let output = if format == "json" {
        serde_json::to_string_pretty(&DiffVerifyJson {
            equivalent, all_laws_passed: t0_report.passed, file: target, module_name: &zero_ir.name,
            ir_sha256: &digest.sha256, canonical_bytes: digest.canonical_bytes, seed_hex: &seed_hex,
            cases_checked: t0_report.total_cases, states: state_rows, laws: law_rows, divergences, elapsed_ms,
        }).map_err(|e| format!("failed to serialize verify --diff JSON: {e}"))?
    } else {
        let mut out = String::new();
        let status = if equivalent { "EQUIVALENT" } else { "DIVERGENCE" };
        let short_hash = &digest.sha256[..digest.sha256.len().min(16)];
        let _ = writeln!(out, "verify --diff  {}  [{status}]\n  file:          {target}\n  ir_sha256:     {short_hash} ({} bytes)\n  seed:          {seed_hex}  cases_checked: {}  elapsed: {elapsed_ms} ms",
            zero_ir.name, digest.canonical_bytes, t0_report.total_cases);
        for st in &state_rows {
            let tag = if st.matched { "MATCH" } else { "DIFF" };
            let _ = writeln!(out, "  [{tag}] state {}: tier0={} tier1={}", st.state_name, st.tier0_passed, st.tier1_passed);
        }
        for l in &law_rows {
            let tag = if l.matched { "MATCH" } else { "DIFF" };
            let _ = writeln!(out, "  [{tag}] law {} ({} cases): tier0={} tier1={}", l.name, l.cases_checked, l.tier0_passed, l.tier1_passed);
        }
        for d in &divergences { let _ = writeln!(out, "  divergence: {d}"); }
        out.trim_end().to_string()
    };

    if equivalent { Ok(output) } else { Err(output) }
}

const DIFF_RUNNER_PRELUDE: &str = r#"struct SplitMix64(u64);
impl SplitMix64 {
    fn new(seed: u64) -> Self { Self(seed) }
    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }
    fn gen_bool(&mut self) -> bool { (self.next_u64() & 1) == 1 }
    fn gen_u64_range(&mut self, lo: u64, hi: u64) -> u64 {
        if lo >= hi { return lo; }
        lo + (u128::from(self.next_u64()) % (u128::from(hi) - u128::from(lo) + 1)) as u64
    }
    fn gen_i64_range(&mut self, lo: i64, hi: i64) -> i64 {
        if lo >= hi { return lo; }
        let span = (i128::from(hi) - i128::from(lo) + 1) as u128;
        (i128::from(lo) + (u128::from(self.next_u64()) % span) as i128) as i64
    }
    fn gen_bytes<const N: usize>(&mut self) -> [u8; N] {
        let mut buf = [0u8; N]; for b in &mut buf { *b = (self.next_u64() & 0xff) as u8; } buf
    }
    fn gen_f64_unit(&mut self) -> f64 { ((self.next_u64() >> 11) as f64 * (1.0 / ((1u64 << 53) as f64)) * 200.0) - 100.0 }
    fn gen_f32_unit(&mut self) -> f32 { self.gen_f64_unit() as f32 }
}
fn main() {
    std::panic::set_hook(Box::new(|_| {}));
"#;

fn generate_tier1_diff_runner(ir: &ZeroCoreIr, crate_id: &str, seed: u64, cases_override: Option<u32>) -> String {
    let mut out = format!("#![allow(unused_variables, unused_mut, unused_imports, dead_code)]\nuse {crate_id}::*;\n\n{DIFF_RUNNER_PRELUDE}");
    for st in &ir.states {
        let _ = writeln!(out, r#"    match std::panic::catch_unwind(|| {}::new().check_invariants()) {{ Ok(true) => println!("STATE\t{}\tPASS"), Ok(false) => println!("STATE\t{}\tFAIL"), Err(_) => println!("STATE\t{}\tPANIC") }}"#, st.name, st.name, st.name, st.name);
    }
    for (law_idx, law) in ir.laws.iter().enumerate() {
        let (law_seed, target_cases) = (seed.wrapping_add(law_idx as u64), cases_override.unwrap_or(law.cases));
        if target_cases == 0 {
            let _ = writeln!(out, r#"    println!("LAW\t{}\tFAIL\t0\tvacuous");"#, law.name);
            continue;
        }
        let _ = writeln!(out, "    {{\n        let mut rng = SplitMix64::new(0x{law_seed:016x});\n        let mut __failed: Option<(u32, &str)> = None;\n        for __case in 0..{target_cases}u32 {{");
        for f in &law.forall {
            let _ = writeln!(out, "            let {}: {} = {};", f.name, f.ty.rust_type(), diff_rng_expr(ir, &f.ty, f.min, f.max));
        }
        let blk = if law.body_rust.contains("'__zero_body") { "'__zero_body: {" } else { "{" };
        let _ = writeln!(out, "            let __res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || -> bool {{ {blk}");
        for line in law.body_rust.lines() { let _ = writeln!(out, "                {line}"); }
        let _ = writeln!(out, r#"            }} }}));
            match __res {{ Ok(true) => {{}}, Ok(false) => {{ __failed = Some((__case, "false")); break; }}, Err(_) => {{ __failed = Some((__case, "panic")); break; }} }}
        }}
        match __failed {{ None => println!("LAW\t{}\tPASS\t{target_cases}"), Some((idx, k)) => println!("LAW\t{}\tFAIL\t{{idx}}\t{{k}}") }}
    }}"#, law.name, law.name);
    }
    let _ = writeln!(out, "}}");
    out
}

fn u64_bounds(min: Option<i128>, max: Option<i128>, span: u64) -> (u64, u64) {
    match (min, max) {
        (Some(a), Some(b)) => (a as u64, b as u64),
        (Some(a), None) => (a as u64, (a as u64).saturating_add(span)),
        (None, Some(b)) => ((b as u64).saturating_sub(span), b as u64),
        (None, None) => (0u64, span),
    }
}

fn diff_rng_expr(ir: &ZeroCoreIr, ty: &ZeroType, min: Option<i128>, max: Option<i128>) -> String {
    match ty {
        ZeroType::Bool => "rng.gen_bool()".into(),
        ZeroType::U8 | ZeroType::U16 | ZeroType::U32 => {
            let cap = ty.max_i128().unwrap_or(i128::from(u32::MAX));
            let (lo, hi) = (min.unwrap_or(0).clamp(0, cap) as u64, max.unwrap_or(cap).clamp(0, cap) as u64);
            format!("rng.gen_u64_range({lo}u64, {hi}u64) as {}", ty.rust_type())
        }
        ZeroType::U64 => { let (lo, hi) = u64_bounds(min, max, 1_000_000); format!("rng.gen_u64_range({lo}u64, {hi}u64)") }
        ZeroType::Usize => { let (lo, hi) = u64_bounds(min, max, 10_000); format!("rng.gen_u64_range({lo}u64, {hi}u64) as usize") }
        ZeroType::I32 => {
            let (lo, hi) = match (min, max) {
                (Some(a), Some(b)) => (a as i64, b as i64),
                (Some(a), None) => (a as i64, (a as i64).saturating_add(10_000).min(i64::from(i32::MAX))),
                (None, Some(b)) => ((b as i64).saturating_sub(10_000).max(i64::from(i32::MIN)), b as i64),
                (None, None) => (-10_000i64, 10_000i64),
            };
            format!("rng.gen_i64_range({}, {}) as i32", format_typed_int(i128::from(lo), &ZeroType::I64), format_typed_int(i128::from(hi), &ZeroType::I64))
        }
        ZeroType::I64 => {
            let (lo, hi) = match (min, max) {
                (Some(a), Some(b)) => (a, b),
                (Some(a), None) => (a, a.saturating_add(1_000_000).min(i128::from(i64::MAX))),
                (None, Some(b)) => (b.saturating_sub(1_000_000).max(i128::from(i64::MIN)), b),
                (None, None) => (-1_000_000i128, 1_000_000i128),
            };
            format!("rng.gen_i64_range({}, {})", format_typed_int(lo, &ZeroType::I64), format_typed_int(hi, &ZeroType::I64))
        }
        ZeroType::F32 => "rng.gen_f32_unit()".into(),
        ZeroType::F64 => "rng.gen_f64_unit()".into(),
        ZeroType::Bytes(n) => format!("rng.gen_bytes::<{n}>()"),
        ZeroType::SecretBytes(n) => format!("R2rZeroSecretBytes::new(rng.gen_bytes::<{n}>())"),
        ZeroType::Array(elem, _) => format!(
            "{{ let mut __a = {}; for __e in &mut __a {{ *__e = {}; }} __a }}",
            ty.default_rust_expr(&ir.enums), diff_rng_expr(ir, elem, None, None)
        ),
        ZeroType::Named(name) => match ir.enums.iter().find(|e| e.name == *name) {
            Some(en) => {
                let arms = en.variants.iter().enumerate().map(|(i, v)| {
                    let vp = to_pascal_case(v);
                    if i + 1 == en.variants.len() { format!("_ => {name}::{vp}") } else { format!("{i} => {name}::{vp}") }
                }).collect::<Vec<_>>().join(", ");
                format!("match rng.gen_u64_range(0, {}u64) {{ {arms} }}", en.variants.len().saturating_sub(1))
            }
            None => format!("{name}::new()"),
        },
    }
}

fn is_zero(n: &usize) -> bool { *n == 0 }

#[derive(Serialize)]
struct CatalogLaw<'a> { name: &'a str, cases: u32, is_property: bool }

#[derive(Serialize)]
struct CatalogJson<'a> {
    unit: &'a str,
    version: &'a str,
    domain: &'a str,
    root_keyword: &'a str,
    compiler: &'a str,
    pure_dsl: bool,
    schema_fp: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    ir_sha256: Option<String>,
    effects: Vec<String>,
    types: Vec<String>,
    entrypoints: Vec<String>,
    helpers: Vec<String>,
    laws: Vec<CatalogLaw<'a>>,
    #[serde(skip_serializing_if = "is_zero")]
    externs_count: usize,
    #[serde(skip_serializing_if = "is_zero")]
    crates_count: usize,
}

pub fn render_inspect_catalog(
    file: &str,
    src: &str,
    reflection: &ReflectionTable,
    format: &str,
) -> Result<String, String> {
    let ir_sha256 = (reflection.root_keyword == "core")
        .then(|| r2r_zero_dsl::lower_to_ir(file, src).ok().map(|m| ir_digest(&m).sha256))
        .flatten();

    let mut effect_set: BTreeSet<String> = reflection.entrypoints.iter().flat_map(|e| &e.effects)
        .chain(reflection.helpers.iter().flat_map(|h| &h.effects))
        .chain(reflection.externs.iter().flat_map(|x| &x.effects))
        .map(ToString::to_string).collect();
    if effect_set.is_empty() && reflection.pure_dsl { effect_set.insert("pure".to_string()); }
    let effects: Vec<String> = effect_set.into_iter().collect();

    let compact_types = reflection.types.len() > 6;
    let types: Vec<String> = reflection.types.iter().map(|t| {
        if compact_types || t.fields.is_empty() {
            format!("{}({}:{})", t.name, t.kind, t.fields.len())
        } else {
            let fs = t.fields.iter().take(5).map(|f| format!("{}:{}", f.name, f.dsl_type)).collect::<Vec<_>>().join(",");
            let more = if t.fields.len() > 5 { format!(",+{}", t.fields.len() - 5) } else { String::new() };
            format!("{}({}: {fs}{more})", t.name, t.kind)
        }
    }).collect();

    let entrypoints: Vec<String> = reflection.entrypoints.iter().map(|ep| {
        let input = ep.input_type.as_deref().unwrap_or("");
        let eff_s = if ep.effects.is_empty() {
            String::new()
        } else {
            format!(" [{}]", ep.effects.iter().map(ToString::to_string).collect::<Vec<_>>().join(","))
        };
        format!("{}({input}) -> {}{eff_s}", ep.name, ep.return_type)
    }).collect();

    let helpers: Vec<String> = reflection.helpers.iter()
        .map(|h| format!("{}({}) -> {}", h.name, h.params.join(", "), h.return_type)).collect();
    let laws: Vec<CatalogLaw<'_>> = reflection.laws.iter()
        .map(|l| CatalogLaw { name: &l.name, cases: l.cases, is_property: l.is_property }).collect();

    if format == "json" {
        return serde_json::to_string(&CatalogJson {
            unit: &reflection.unit_name, version: &reflection.version, domain: &reflection.domain,
            root_keyword: &reflection.root_keyword, compiler: &reflection.compiler,
            pure_dsl: reflection.pure_dsl, schema_fp: &reflection.schema_fp, ir_sha256,
            effects, types, entrypoints, helpers, laws,
            externs_count: reflection.externs.len(), crates_count: reflection.crates.len(),
        }).map_err(|e| format!("failed to serialize inspect catalog JSON: {e}"));
    }

    let mut out = String::new();
    let fp_short = reflection.schema_fp.strip_prefix("r2r1:")
        .map(|h| format!("r2r1:{}", &h[..h.len().min(16)]))
        .unwrap_or_else(|| reflection.schema_fp.clone());
    let _ = writeln!(out, "# catalog {} v{} (domain={} root={} compiler={} pure={})",
        reflection.unit_name, reflection.version, reflection.domain,
        reflection.root_keyword, reflection.compiler, reflection.pure_dsl);
    let _ = write!(out, "schema_fp: {fp_short}");
    if let Some(ref h) = ir_sha256 { let _ = write!(out, "  ir_sha256: {}", &h[..h.len().min(16)]); }
    let _ = writeln!(out, "  effects: {}", effects.join(", "));
    if !types.is_empty() { let _ = writeln!(out, "types ({}): {}", types.len(), types.join(", ")); }
    if !entrypoints.is_empty() {
        let _ = writeln!(out, "entrypoints ({}):", entrypoints.len());
        for ep in &entrypoints { let _ = writeln!(out, "  - {ep}"); }
    }
    if !helpers.is_empty() { let _ = writeln!(out, "helpers ({}): {}", helpers.len(), helpers.join("; ")); }
    if !laws.is_empty() {
        let law_s = laws.iter().map(|l| {
            if l.is_property { format!("{}(cases={})", l.name, l.cases) } else { format!("{}(example)", l.name) }
        }).collect::<Vec<_>>().join(", ");
        let _ = writeln!(out, "laws ({}): {law_s}", laws.len());
    }
    if !reflection.externs.is_empty() || !reflection.crates.is_empty() {
        let _ = writeln!(out, "externs: {}  crates: {}", reflection.externs.len(), reflection.crates.len());
    }
    Ok(out.trim_end().to_string())
}
