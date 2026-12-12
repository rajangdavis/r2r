#![forbid(unsafe_code)]

use crate::runtime::read_source_file;
use r2r_compose::{ComposeIr, PartKind};
use r2r_core::DomainRegistry;
use r2r_ir::{
    run_module_sim, EvalConfig, FaultProfile, SimConfig, SimFailure, SimHost, SimReport,
    DEFAULT_LAW_SEED,
};
use serde::Serialize;
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};

const DEFAULT_SIM_STEPS: usize = 256;
const MAX_TEXT_FAILURES: usize = 10;

fn parse_seed(raw: &str) -> Result<u64, String> {
    let clean = raw.trim().replace('_', "");
    if clean.is_empty() {
        return Ok(DEFAULT_LAW_SEED);
    }
    let parsed = match clean
        .strip_prefix("0x")
        .or_else(|| clean.strip_prefix("0X"))
    {
        Some(hex) => u64::from_str_radix(hex, 16),
        None => clean.parse::<u64>(),
    };
    parsed.map_err(|_| format!("invalid --seed '{raw}': expected unsigned decimal or 0x hex u64"))
}

fn parse_steps(raw: &str) -> Result<usize, String> {
    let clean = raw.trim().replace('_', "");
    if clean.is_empty() {
        return Ok(DEFAULT_SIM_STEPS);
    }
    let n = clean
        .parse::<usize>()
        .map_err(|_| format!("invalid --steps '{raw}': expected positive integer"))?;
    if n == 0 {
        return Err("invalid --steps '0': must be >= 1 (vacuous-truth guard)".to_string());
    }
    Ok(n)
}

fn parse_fuel(raw: &str) -> Result<u64, String> {
    let clean = raw.trim().replace('_', "");
    if clean.is_empty() {
        return Ok(EvalConfig::default().fuel);
    }
    let n = clean
        .parse::<u64>()
        .map_err(|_| format!("invalid --fuel '{raw}': expected positive u64"))?;
    if n == 0 {
        return Err("invalid --fuel '0': must be >= 1".to_string());
    }
    Ok(n)
}

fn fmt_elapsed(us: u64) -> String {
    if us >= 1_000 {
        format!("{:.2} ms", us as f64 / 1_000.0)
    } else {
        format!("{us} us")
    }
}

fn resolve_part_path(compose_file: &str, rel_path: &str, resolved_path: &str) -> PathBuf {
    if !resolved_path.is_empty() {
        let candidate = PathBuf::from(resolved_path);
        if candidate.is_file() {
            return candidate;
        }
    }
    let rel = Path::new(rel_path);
    if rel.is_absolute() {
        rel.to_path_buf()
    } else {
        Path::new(compose_file)
            .parent()
            .unwrap_or_else(|| Path::new("."))
            .join(rel)
    }
}

fn mount_compose_core_parts(
    compose_file: &str,
    compose_ir: &ComposeIr,
    host: &mut SimHost,
) -> Result<(), String> {
    for part in &compose_ir.parts {
        let PartKind::DomainFile {
            file: rel_path,
            resolved_path,
            ..
        } = &part.kind
        else {
            continue;
        };
        let candidate = resolve_part_path(compose_file, rel_path, resolved_path);
        if !candidate.is_file() {
            continue;
        }
        let part_path_str = candidate.to_string_lossy().into_owned();
        let part_src = fs::read_to_string(&candidate).map_err(|e| {
            format!(
                "cannot read compose part '{}' at '{}': {e}",
                part.name, part_path_str
            )
        })?;
        let part_root = DomainRegistry::detect_root(&part_src).map_err(|e| e.to_string())?;
        if part_root.as_deref() == Some("core") {
            let part_ir_mod = r2r_zero_dsl::lower_to_ir(&part_path_str, &part_src).map_err(|e| {
                format!(
                    "failed to lower compose part '{}' ('{}'): {e}",
                    part.name, part_path_str
                )
            })?;
            host.mount_direct_module(&part.name, part_ir_mod);
        }
    }
    Ok(())
}

fn run_core_sim(
    file: &str,
    src: &str,
    seed: u64,
    steps: usize,
    faults: FaultProfile,
    fuel: u64,
) -> Result<SimReport, String> {
    let ir_mod = r2r_zero_dsl::lower_to_ir(file, src).map_err(|e| e.to_string())?;
    let mut host = SimHost::new("core", &ir_mod.name, seed, faults.clone());
    let cfg = SimConfig {
        seed,
        steps,
        eval: EvalConfig {
            fuel,
            ..EvalConfig::default()
        },
        faults,
    };
    Ok(run_module_sim(&ir_mod, &mut host, &cfg))
}

fn run_compose_sim(
    file: &str,
    src: &str,
    seed: u64,
    steps: usize,
    faults: FaultProfile,
    fuel: u64,
) -> Result<SimReport, String> {
    let (compose_ir, analyzed) = r2r_compose::compile(file, src).map_err(|e| e.to_string())?;
    let ir_mod =
        r2r_compose::lower_direct_capabilities(&compose_ir, &analyzed).map_err(|e| e.to_string())?;
    let mut host = SimHost::new("compose", &ir_mod.name, seed, faults.clone());
    mount_compose_core_parts(file, &compose_ir, &mut host)?;
    let cfg = SimConfig {
        seed,
        steps,
        eval: EvalConfig {
            fuel,
            ..EvalConfig::default()
        },
        faults,
    };
    Ok(run_module_sim(&ir_mod, &mut host, &cfg))
}

fn run_temporal_sim(
    file: &str,
    src: &str,
    seed: u64,
    steps: usize,
    faults: FaultProfile,
) -> Result<SimReport, String> {
    let temp_ir = r2r_jiff::compile(file, src).map_err(|e| e.to_string())?;
    let mut host = SimHost::new("temporal", &temp_ir.name, seed, faults);
    Ok(r2r_jiff::run_jiff_dst_sim(&temp_ir, &mut host, steps))
}

#[derive(Serialize)]
struct SimOutputJson<'a> {
    file: &'a str,
    domain: &'a str,
    module: &'a str,
    seed: u64,
    steps_executed: usize,
    faults_injected: usize,
    invariants_checked: usize,
    passed: bool,
    failures: &'a [SimFailure],
    trace_sha256: &'a str,
    events_count: usize,
    elapsed_us: u64,
    regressions_executed: usize,
    regressions_passed: usize,
    #[serde(skip_serializing_if = "crate::regressions::no_failures")]
    regression_failures: &'a [crate::regressions::RegressionFailure],
    #[serde(skip_serializing_if = "Option::is_none")]
    trace_file: Option<&'a str>,
}

fn format_text(
    file: &str,
    report: &SimReport,
    reg: &crate::regressions::RegressionReport,
    trace_file: Option<&str>,
) -> String {
    let mut out = String::new();
    let status = if report.passed && reg.all_passed() { "PASS" } else { "FAIL" };
    let short_hash = &report.trace_sha256[..report.trace_sha256.len().min(16)];
    let _ = writeln!(
        out,
        "r2r sim {file} (domain={}, module={}, seed=0x{:016x}, steps={})",
        report.domain, report.module, report.seed, report.steps_executed
    );
    let _ = writeln!(
        out,
        "result: {status}  invariants={}  faults={}  events={}  trace_sha256={short_hash}..  ({})",
        report.invariants_checked,
        report.faults_injected,
        report.trace.events.len(),
        fmt_elapsed(report.elapsed_us),
    );
    for fail in report.failures.iter().take(MAX_TEXT_FAILURES) {
        let _ = writeln!(
            out,
            "  FAIL [step {}] {}: {}",
            fail.step, fail.target, fail.reason
        );
    }
    if report.failures.len() > MAX_TEXT_FAILURES {
        let _ = writeln!(
            out,
            "  ... and {} more failure(s)",
            report.failures.len() - MAX_TEXT_FAILURES
        );
    }
    if reg.regressions_executed > 0 {
        let _ = writeln!(
            out,
            "regressions: {}/{} passed",
            reg.regressions_passed, reg.regressions_executed
        );
        for rf in &reg.failures {
            let _ = writeln!(
                out,
                "  FAIL [regression {} (seed={})]: {}",
                rf.seed_path, rf.seed_hex, rf.reason
            );
        }
    }
    if let Some(path) = trace_file {
        let _ = writeln!(out, "trace: {path}");
    }
    out.trim_end_matches('\n').to_string()
}

pub fn run_sim(
    file: &str,
    seed_raw: &str,
    steps_raw: &str,
    faults_raw: &str,
    fuel_raw: &str,
    format: &str,
    trace_path: &str,
) -> Result<String, String> {
    let seed = parse_seed(seed_raw)?;
    let steps = parse_steps(steps_raw)?;
    let faults = FaultProfile::parse_csv(faults_raw)?;
    let fuel = parse_fuel(fuel_raw)?;
    let src = read_source_file(file)?;
    let root = DomainRegistry::detect_root(&src).map_err(|e| e.to_string())?;

    let run_once = |s: u64, st: usize, fl: FaultProfile| -> Result<SimReport, String> {
        match root.as_deref() {
            Some("core") => run_core_sim(file, &src, s, st, fl, fuel),
            Some("compose") => run_compose_sim(file, &src, s, st, fl, fuel),
            Some("temporal") => run_temporal_sim(file, &src, s, st, fl),
            Some(other) => Err(format!(
                "r2r sim currently supports 'core', 'compose' (over: :direct), and 'temporal' (r2r-jiff dst_law) domains; '{file}' uses root keyword '{other}'"
            )),
            None => Err(format!(
                "could not detect DSL root keyword in '{file}'; r2r sim currently supports 'core', 'compose' (over: :direct), and 'temporal' (r2r-jiff dst_law) domains"
            )),
        }
    };
    let report = run_once(seed, steps, faults.clone())?;
    let reg_report = crate::regressions::run_sim_regressions(file, steps, &faults, run_once)?;
    let overall_passed = report.passed && reg_report.all_passed();

    let trace_opt = {
        let trimmed = trace_path.trim();
        if trimmed.is_empty() {
            None
        } else {
            Some(trimmed)
        }
    };
    if let Some(path) = trace_opt {
        let trace_json = serde_json::to_string_pretty(&report.trace)
            .map_err(|e| format!("failed to serialize replay trace JSON: {e}"))?;
        fs::write(path, trace_json)
            .map_err(|e| format!("failed to write replay trace '{path}': {e}"))?;
    }

    let rendered = if format == "json" {
        serde_json::to_string_pretty(&SimOutputJson {
            file,
            domain: &report.domain,
            module: &report.module,
            seed: report.seed,
            steps_executed: report.steps_executed,
            faults_injected: report.faults_injected,
            invariants_checked: report.invariants_checked,
            passed: overall_passed,
            failures: &report.failures,
            trace_sha256: &report.trace_sha256,
            events_count: report.trace.events.len(),
            elapsed_us: report.elapsed_us,
            regressions_executed: reg_report.regressions_executed,
            regressions_passed: reg_report.regressions_passed,
            regression_failures: &reg_report.failures,
            trace_file: trace_opt,
        })
        .map_err(|e| format!("failed to serialize sim JSON: {e}"))?
    } else {
        format_text(file, &report, &reg_report, trace_opt)
    };

    if overall_passed {
        Ok(rendered)
    } else {
        Err(rendered)
    }
}
