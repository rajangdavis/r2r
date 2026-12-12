#![forbid(unsafe_code)]

//! Phoenix "Production as a Compiler Input" canonical regression seed replay
//! for `r2r sim` and `r2r law`.

use r2r_core::fips::sha256_hex;
use r2r_ir::{eval_fn, eval_module_laws, EvalConfig, FaultProfile, IrModule, SimReport};
use serde::Serialize;
use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};

/// Parsed canonical regression seed discovered under `laws/regressions/`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegressionSeed {
    pub path: PathBuf,
    pub seed: u64,
    pub function: Option<String>,
    pub steps: Option<usize>,
    pub faults: Option<String>,
    pub cases: Option<u32>,
    pub payload_hex: Option<String>,
}

/// First failure encountered while replaying regression seeds (fail-fast).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RegressionFailure {
    pub seed_path: String,
    pub seed_hex: String,
    pub reason: String,
}

/// Summary of auto-discovered regression seed execution.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct RegressionReport {
    pub regressions_executed: usize,
    pub regressions_passed: usize,
    pub failures: Vec<RegressionFailure>,
}

impl RegressionReport {
    pub fn all_passed(&self) -> bool { self.failures.is_empty() }
}

pub fn no_failures(failures: &[RegressionFailure]) -> bool { failures.is_empty() }

/// Parse a decimal or `0x`-prefixed hexadecimal `u64` seed.
pub fn parse_seed_u64(raw: &str) -> Result<u64, String> {
    let clean = raw.trim().replace('_', "");
    if clean.is_empty() { return Err("empty regression seed".to_string()); }
    match clean.strip_prefix("0x").or_else(|| clean.strip_prefix("0X")) {
        Some(hex) => u64::from_str_radix(hex, 16),
        None => clean.parse::<u64>(),
    }.map_err(|_| format!("invalid regression seed '{raw}': expected u64 decimal or 0x hex"))
}

fn seed_from_bytes(bytes: &[u8]) -> u64 { u64::from_str_radix(&sha256_hex(bytes)[..16], 16).unwrap_or(1) }
fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes { let _ = write!(out, "{b:02x}"); }
    out
}

fn parse_json_seed(path: &Path, raw: &str) -> Result<RegressionSeed, String> {
    let val: serde_json::Value = serde_json::from_str(raw)
        .map_err(|e| format!("invalid JSON regression seed '{}': {e}", path.display()))?;
    let obj = val.as_object()
        .ok_or_else(|| format!("regression seed '{}' must be a JSON object", path.display()))?;
    let seed = match obj.get("seed") {
        Some(serde_json::Value::Number(n)) => n.as_u64().ok_or_else(|| format!("invalid 'seed' in '{}'", path.display()))?,
        Some(serde_json::Value::String(s)) => parse_seed_u64(s).map_err(|e| format!("in '{}': {e}", path.display()))?,
        _ => return Err(format!("missing required 'seed' field in '{}'", path.display())),
    };
    Ok(RegressionSeed {
        path: path.to_path_buf(), seed,
        function: obj.get("fn").or_else(|| obj.get("function")).and_then(|v| v.as_str()).map(str::to_string),
        steps: obj.get("steps").and_then(|v| v.as_u64()).map(|n| n as usize),
        cases: obj.get("cases").and_then(|v| v.as_u64()).map(|n| n as u32),
        faults: obj.get("faults").and_then(|v| v.as_str()).map(str::to_string),
        payload_hex: obj.get("payload_hex").and_then(|v| v.as_str()).map(str::to_string),
    })
}

fn parse_kv_seed(path: &Path, raw: &str) -> Result<Option<RegressionSeed>, String> {
    let (mut seed, mut function, mut steps, mut faults, mut cases, mut payload_hex) = (None, None, None, None, None, None);
    let mut saw_kv = false;
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed == "r2r1" { continue; }
        let Some((k, v)) = trimmed.split_once('=') else { return Ok(None); };
        saw_kv = true;
        match (k.trim(), v.trim()) {
            ("seed", v) => seed = Some(parse_seed_u64(v)?),
            ("fn" | "function", v) => function = Some(v.to_string()),
            ("steps", v) => steps = Some(v.parse::<usize>().map_err(|_| format!("invalid steps '{v}'"))?),
            ("cases", v) => cases = Some(v.parse::<u32>().map_err(|_| format!("invalid cases '{v}'"))?),
            ("faults", v) => faults = Some(v.to_string()),
            ("payload_hex", v) => payload_hex = Some(v.to_string()),
            _ => {}
        }
    }
    if !saw_kv { return Ok(None); }
    let seed = seed.ok_or_else(|| format!("missing 'seed=' in '{}'", path.display()))?;
    Ok(Some(RegressionSeed { path: path.to_path_buf(), seed, function, steps, faults, cases, payload_hex }))
}

fn parse_hex_seed(path: &Path, raw: &str) -> Result<RegressionSeed, String> {
    if let Some(kv) = parse_kv_seed(path, raw)? { return Ok(kv); }
    let hex_body: String = raw.lines().map(|l| l.split('#').next().unwrap_or("").trim()).collect();
    let stripped = hex_body.strip_prefix("0x").or_else(|| hex_body.strip_prefix("0X")).unwrap_or(&hex_body).replace('_', "");
    if stripped.is_empty() || !stripped.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(format!("invalid hex regression seed '{}'", path.display()));
    }
    let seed = u64::from_str_radix(&stripped[..stripped.len().min(16)], 16)
        .map_err(|_| format!("invalid hex seed value in '{}'", path.display()))?;
    let payload_hex = (stripped.len() > 16).then_some(stripped);
    Ok(RegressionSeed { path: path.to_path_buf(), seed, function: None, steps: None, faults: None, cases: None, payload_hex })
}

fn parse_seed_file(path: &Path) -> Result<RegressionSeed, String> {
    let ext = path.extension().and_then(|e| e.to_str()).unwrap_or("");
    let bytes = fs::read(path).map_err(|e| format!("cannot read regression seed '{}': {e}", path.display()))?;
    if ext == "json" {
        return parse_json_seed(path, &String::from_utf8(bytes).map_err(|_| format!("non-UTF-8 JSON seed '{}'", path.display()))?);
    }
    if ext == "hex" {
        return parse_hex_seed(path, &String::from_utf8(bytes).map_err(|_| format!("non-UTF-8 hex seed '{}'", path.display()))?);
    }
    if let Ok(raw) = String::from_utf8(bytes.clone()) {
        let body = raw.trim().strip_prefix("r2r1:").map(str::trim).unwrap_or(raw.trim());
        if body.starts_with('{') { return parse_json_seed(path, body); }
        if let Some(kv) = parse_kv_seed(path, body)? { return Ok(kv); }
    }
    Ok(RegressionSeed { path: path.to_path_buf(), seed: seed_from_bytes(&bytes), function: None, steps: None, faults: None, cases: None, payload_hex: Some(hex_encode(&bytes)) })
}

/// Auto-discover canonical `.r2r1`, `.hex`, and `.json` replay seeds under
/// `<spec-dir>/laws/regressions/` (and `./laws/regressions/` if distinct).
pub fn discover_regression_seeds(spec_file: &str) -> Result<Vec<RegressionSeed>, String> {
    let mut dirs = Vec::new();
    if let Some(parent) = Path::new(spec_file).parent() {
        dirs.push(if parent.as_os_str().is_empty() { PathBuf::from("laws/regressions") } else { parent.join("laws/regressions") });
    }
    dirs.push(PathBuf::from("laws/regressions"));
    let mut seen_dirs = BTreeSet::new();
    let mut files = Vec::new();
    for dir in dirs {
        if !dir.is_dir() { continue; }
        let canon = fs::canonicalize(&dir).unwrap_or_else(|_| dir.clone());
        if !seen_dirs.insert(canon) { continue; }
        for entry in fs::read_dir(&dir).map_err(|e| format!("cannot read '{}': {e}", dir.display()))?.flatten() {
            let p = entry.path();
            if p.is_file() && matches!(p.extension().and_then(|e| e.to_str()), Some("r2r1" | "hex" | "json")) {
                files.push(p);
            }
        }
    }
    files.sort();
    files.iter().map(|p| parse_seed_file(p)).collect()
}

/// Replay all discovered regression seeds against an `IrModule` for `r2r law`. Fail-fast.
pub fn run_law_regressions(spec_file: &str, ir_module: &IrModule, fuel: u64) -> Result<RegressionReport, String> {
    let seeds = discover_regression_seeds(spec_file)?;
    let mut report = RegressionReport::default();
    let cfg = EvalConfig { fuel, ..EvalConfig::default() };
    for seed in seeds {
        report.regressions_executed += 1;
        let (seed_hex, seed_path) = (format!("0x{:016x}", seed.seed), seed.path.display().to_string());
        if let Some(ref target_fn) = seed.function {
            if ir_module.functions.iter().any(|f| f.name == *target_fn && f.params.is_empty()) {
                if let Err(err) = eval_fn(ir_module, target_fn, Vec::new(), &cfg) {
                    report.failures.push(RegressionFailure { seed_path, seed_hex, reason: format!("fn `{target_fn}` failed: {err}") });
                    break;
                }
                report.regressions_passed += 1;
                continue;
            }
        }
        let law_rep = eval_module_laws(ir_module, seed.seed, seed.cases, &cfg);
        let failed = match &seed.function {
            Some(name) => law_rep.laws.iter().find(|l| l.name == *name && !l.passed).map(|l| format!("law `{}` failed", l.name)),
            None if !law_rep.passed => law_rep.laws.iter().find(|l| !l.passed).map(|l| format!("law `{}` failed", l.name)).or_else(|| Some("state invariant or law failed".to_string())),
            None => None,
        };
        if let Some(reason) = failed {
            report.failures.push(RegressionFailure { seed_path, seed_hex, reason });
            break;
        }
        report.regressions_passed += 1;
    }
    Ok(report)
}

/// Replay all discovered regression seeds for `r2r sim`. Fails fast with seed path.
pub fn run_sim_regressions<F>(spec_file: &str, default_steps: usize, default_faults: &FaultProfile, mut run_one: F) -> Result<RegressionReport, String>
where F: FnMut(u64, usize, FaultProfile) -> Result<SimReport, String> {
    let seeds = discover_regression_seeds(spec_file)?;
    let mut report = RegressionReport::default();
    for seed in seeds {
        report.regressions_executed += 1;
        let (seed_hex, seed_path) = (format!("0x{:016x}", seed.seed), seed.path.display().to_string());
        let steps = seed.steps.unwrap_or(default_steps);
        let faults = match &seed.faults { Some(csv) => FaultProfile::parse_csv(csv)?, None => default_faults.clone() };
        let sim_rep = run_one(seed.seed, steps, faults)?;
        if !sim_rep.passed {
            let reason = sim_rep.failures.first().map(|f| format!("step {} ({}): {}", f.step, f.target, f.reason)).unwrap_or_else(|| "simulation invariant failed".to_string());
            report.failures.push(RegressionFailure { seed_path, seed_hex, reason });
            break;
        }
        report.regressions_passed += 1;
    }
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};
    static SEQ: AtomicU64 = AtomicU64::new(0);
    fn temp_dir(label: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("r2r_reg_{label}_{}_{}", std::process::id(), SEQ.fetch_add(1, Ordering::Relaxed)));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("laws/regressions")).unwrap();
        dir
    }
    const GOOD_CORE: &str = "core \"reg_good\", version: \"0.1.0\" do\n  set :profile, :no_std_core\n  set :rust, :none\n  const :ONE, :u64, 1\n  law :ok, cases: 8 do\n    forall :x, :u64, min: 0, max: 100\n    body do |x|\n      x.saturating_add(ONE) >= x\n    end\n  end\nend\n";
    const BAD_CORE: &str = "core \"reg_bad\", version: \"0.1.0\" do\n  set :profile, :no_std_core\n  set :rust, :none\n  const :LIM, :u64, 5\n  law :tiny, cases: 16 do\n    forall :x, :u64, min: 0, max: 500\n    body do |x|\n      x < LIM\n    end\n  end\nend\n";
    #[test]
    fn discovers_and_replays_json_hex_r2r1_seeds() {
        let dir = temp_dir("discover");
        let spec = dir.join("spec.rbst");
        fs::write(&spec, GOOD_CORE).unwrap();
        let rdir = dir.join("laws/regressions");
        fs::write(rdir.join("01_prod.json"), r#"{"seed":"0x1234","cases":4,"steps":12,"faults":"drop"}"#).unwrap();
        fs::write(rdir.join("02_hex.hex"), "# prod\n0xdeadbeef\n").unwrap();
        fs::write(rdir.join("03_frame.r2r1"), [b'r', b'2', b'r', b'1', 1, 2, 3, 4]).unwrap();
        let seeds = discover_regression_seeds(spec.to_str().unwrap()).unwrap();
        assert_eq!(seeds.len(), 3);
        assert_eq!((seeds[0].seed, seeds[0].steps, seeds[1].seed), (0x1234, Some(12), 0xdeadbeef));
        let ir_mod = r2r_zero_dsl::lower_to_ir(spec.to_str().unwrap(), GOOD_CORE).unwrap();
        let rep = run_law_regressions(spec.to_str().unwrap(), &ir_mod, 100_000).unwrap();
        assert_eq!((rep.regressions_executed, rep.regressions_passed, rep.all_passed()), (3, 3, true));
        let _ = fs::remove_dir_all(&dir);
    }
    #[test]
    fn law_regression_fails_fast_with_seed_path() {
        let dir = temp_dir("failfast");
        let spec = dir.join("bad.rbst");
        fs::write(&spec, BAD_CORE).unwrap();
        let rdir = dir.join("laws/regressions");
        fs::write(rdir.join("01_crash.json"), r#"{"seed":42,"cases":32}"#).unwrap();
        fs::write(rdir.join("02_later.json"), r#"{"seed":99,"cases":32}"#).unwrap();
        let ir_mod = r2r_zero_dsl::lower_to_ir(spec.to_str().unwrap(), BAD_CORE).unwrap();
        let rep = run_law_regressions(spec.to_str().unwrap(), &ir_mod, 100_000).unwrap();
        assert!(!rep.all_passed() && rep.regressions_executed == 1 && rep.failures[0].seed_path.contains("01_crash.json"));
        let _ = fs::remove_dir_all(&dir);
    }
}
