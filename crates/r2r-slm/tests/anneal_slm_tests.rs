use r2r_slm::anneal::{
    emit_slm_anneal_bundle, preflight_bundle, verify_bundle_with_cargo_anneal, AnnealBundle,
    AnnealRunStatus,
};
use r2r_slm::{compile, SlmIr};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

static TEMP_SEQ: AtomicU64 = AtomicU64::new(1);

struct TempDirGuard(PathBuf);
impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn temp_dir(label: &str) -> TempDirGuard {
    let id = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "r2r_slm_anneal_{label}_{}_{id}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp dir");
    TempDirGuard(dir)
}

fn fixture_source() -> String {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("test")
        .join("fixtures")
        .join("slm_compose_demo")
        .join("tiny_lm.rbst");
    assert!(path.is_file(), "missing fixture {}", path.display());
    fs::read_to_string(&path).expect("read tiny_lm fixture")
}

fn tiny_bundle() -> AnnealBundle {
    let ir = compile("tiny_lm.rbst", &fixture_source()).expect("compile tiny_lm");
    emit_slm_anneal_bundle(&ir)
}

/// Compile the emitted lib.rs with the real rustc oracle (-D warnings) and
/// return the produced rlib path.
fn build_lib(dir: &Path, bundle: &AnnealBundle, crate_name: &str) -> PathBuf {
    let lib = dir.join("lib.rs");
    fs::write(&lib, &bundle.rust_source).expect("write lib.rs");
    let out = Command::new("rustc")
        .args([
            "--edition",
            "2021",
            "--crate-type",
            "lib",
            "--crate-name",
            crate_name,
            "-D",
            "warnings",
            "--out-dir",
        ])
        .arg(dir)
        .arg(&lib)
        .output()
        .expect("rustc is available");
    let stderr = String::from_utf8_lossy(&out.stderr).to_string();
    assert!(out.status.success(), "rustc failed:\n{stderr}");
    assert!(stderr.trim().is_empty(), "rustc warnings:\n{stderr}");
    let rlib = dir.join(format!("lib{crate_name}.rlib"));
    assert!(rlib.exists(), "expected rlib at {}", rlib.display());
    rlib
}

/// Build the emitted crate, link a driver, run it, and return its stdout.
fn build_and_run(dir: &Path, bundle: &AnnealBundle, crate_name: &str, driver_src: &str) -> String {
    let rlib = build_lib(dir, bundle, crate_name);
    let driver = dir.join("driver.rs");
    fs::write(&driver, driver_src).expect("write driver");
    let bin = dir.join("driver_bin");
    let out = Command::new("rustc")
        .args(["--edition", "2021", "-D", "warnings", "-L"])
        .arg(dir)
        .arg("--extern")
        .arg(format!("{crate_name}={}", rlib.display()))
        .arg("-o")
        .arg(&bin)
        .arg(&driver)
        .output()
        .expect("rustc driver");
    let stderr = String::from_utf8_lossy(&out.stderr).to_string();
    assert!(out.status.success(), "driver build failed:\n{stderr}");
    let run = Command::new(&bin).output().expect("run driver");
    assert!(
        run.status.success(),
        "driver failed: {}",
        String::from_utf8_lossy(&run.stderr)
    );
    String::from_utf8_lossy(&run.stdout).to_string()
}

fn assert_mutant_returns_zero(label: &str, ir: SlmIr) {
    let bundle = emit_slm_anneal_bundle(&ir);
    if let Err(errors) = preflight_bundle(&bundle) {
        panic!("mutant '{label}' must still pass preflight: {errors:?}");
    }
    let dir = temp_dir(label);
    let driver = "fn main() { assert_eq!(slm_bad::slm_shape_valid(), 0); }\n";
    build_and_run(&dir.0, &bundle, "slm_bad", driver);
}

#[test]
fn emitted_slm_profile_v1_passes_preflight_and_rustc_oracle() {
    let bundle = tiny_bundle();
    assert!(
        bundle
            .rust_source
            .starts_with("#![no_std]\n#![forbid(unsafe_code)]\n\n"),
        "Profile v1 lib.rs must open with no_std + forbid(unsafe_code)"
    );
    assert_eq!(bundle.roots, vec!["slm_shape_valid".to_string()]);
    assert!(bundle.request_json.contains("\"schema_version\": 1"));
    if let Err(errors) = preflight_bundle(&bundle) {
        panic!("emitted bundle must pass preflight: {errors:?}");
    }
    let dir = temp_dir("oracle_pos");
    let driver = "fn main() { println!(\"{}\", slm_anneal::slm_shape_valid()); }\n";
    let stdout = build_and_run(&dir.0, &bundle, "slm_anneal", driver);
    assert_eq!(stdout.trim(), "1", "valid slm shape must return 1");
}

#[test]
fn invalid_slm_mutant_compiles_and_returns_zero() {
    let base = compile("tiny_lm.rbst", &fixture_source()).expect("compile tiny_lm");

    let mut odd = base.clone();
    odd.attention.head_dim = 3;
    assert_mutant_returns_zero("head_dim_odd", odd);

    let mut misaligned = base.clone();
    if let Some(e) = misaligned.engram.as_mut() {
        e.alignment = 300;
    } else {
        panic!("tiny_lm fixture must carry an engram table");
    }
    assert_mutant_returns_zero("engram_alignment", misaligned);

    let mut over_budget = base.clone();
    let peak = over_budget
        .layout
        .as_ref()
        .expect("layout computed")
        .peak_sram_tile_bytes;
    over_budget.target.sram_budget_bytes = Some(peak.saturating_sub(1));
    assert_mutant_returns_zero("sram_over_budget", over_budget);
}

#[test]
fn live_cargo_anneal_verifies_positive_and_kills_negative_mutant() {
    if r2r_core::skip_live_anneal_requested() {
        eprintln!("R2R_SKIP_LIVE_ANNEAL=1; skipping live cargo-anneal verification");
        return;
    }
    let installed = Command::new("cargo")
        .args(["anneal", "--version"])
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false);
    if !installed {
        eprintln!("skipping live cargo-anneal test: cargo-anneal not installed");
        return;
    }

    let positive = tiny_bundle();
    let dir_pos = temp_dir("anneal_live_pos");
    let pos = verify_bundle_with_cargo_anneal(&positive, &dir_pos.0);
    if matches!(
        pos.status,
        AnnealRunStatus::SetupRequired | AnnealRunStatus::ToolchainMissing
    ) {
        eprintln!("skipping live cargo-anneal test: {:?} {}", pos.status, pos.detail);
        return;
    }
    assert_eq!(
        pos.status,
        AnnealRunStatus::Verified,
        "positive bundle must verify: {:?}\n{}",
        pos.status,
        pos.detail
    );
    let receipt = pos.receipt.as_ref().expect("verified run must carry a receipt");
    assert_eq!(receipt.schema_version, 3);
    assert!(receipt.taint_reasons.is_empty(), "receipt must be untainted");
    let sandbox = receipt.elaboration_sandbox.as_deref().unwrap_or("");
    assert!(
        !sandbox.is_empty() && sandbox != "none",
        "elaboration_sandbox must be a real sandbox, got {sandbox:?}"
    );
    let audit = pos.audit.as_ref().expect("verified run must carry an audit");
    assert!(audit.valid && audit.untainted, "audit: {audit:?}");

    let mut neg_ir = compile("tiny_lm.rbst", &fixture_source()).expect("compile tiny_lm");
    neg_ir.attention.head_dim = 3;
    let negative = emit_slm_anneal_bundle(&neg_ir);
    assert!(preflight_bundle(&negative).is_ok());
    let dir_neg = temp_dir("anneal_live_neg");
    let neg = verify_bundle_with_cargo_anneal(&negative, &dir_neg.0);
    assert_eq!(
        neg.status,
        AnnealRunStatus::Failed,
        "invalid mutant must be killed live: {:?}\n{}",
        neg.status,
        neg.detail
    );
}
