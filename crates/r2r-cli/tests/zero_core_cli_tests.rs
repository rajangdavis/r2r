use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

fn r2r_bin() -> &'static str {
    env!("CARGO_BIN_EXE_r2r")
}

fn temp_dir(label: &str) -> PathBuf {
    let n = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let base = std::env::var_os("CARGO_TARGET_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(std::env::temp_dir);
    let dir = base
        .join("r2r-cli-zero-core-tests")
        .join(format!("{label}-{}-{n}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create test temp dir");
    dir
}

fn run_r2r(args: &[&str]) -> (i32, String, String) {
    let out = Command::new(r2r_bin())
        .args(args)
        .env("R2R_NO_RUBY_FALLBACK", "1")
        .output()
        .unwrap_or_else(|e| panic!("failed to run r2r {:?}: {e}", args));
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

#[test]
fn zero_core_new_check_inspect_build_and_live_no_std_cargo_test() {
    let dir = temp_dir("zero-core-e2e");
    let dir_s = dir.to_str().unwrap();

    // 1. Scaffold starter core spec natively (and verify zero_core / zero aliases)
    let (code, out, err) = run_r2r(&["new", "core", "hello_core", "-o", dir_s]);
    assert_eq!(code, 0, "new core failed: stderr={err}");
    let spec_path = dir.join("hello_core.rbst");
    assert!(spec_path.is_file(), "expected {}", spec_path.display());
    assert!(out.contains("hello_core.rbst"), "out={out}");
    let spec_s = spec_path.to_str().unwrap();

    for (alias, unit) in [("zero_core", "alias_zc"), ("zero", "alias_z")] {
        let (c, _o, e) = run_r2r(&["new", alias, unit, "-o", dir_s]);
        assert_eq!(c, 0, "new {alias} failed: stderr={e}");
        let p = dir.join(format!("{unit}.rbst"));
        assert!(p.is_file(), "expected {}", p.display());
        fs::remove_file(&p).expect("cleanup alias scaffold");
    }

    // 2. Native pure check
    let (code, out, err) = run_r2r(&["check", spec_s, "--pure"]);
    assert_eq!(code, 0, "check core --pure failed: stderr={err}");
    assert!(out.contains("r2r-zero-dsl"), "out={out}");
    assert!(out.contains("fp=r2r1:"), "out={out}");

    // 3. Native inspect --format json
    let (code, out, err) = run_r2r(&["inspect", spec_s, "--format", "json"]);
    assert_eq!(code, 0, "inspect core failed: stderr={err}");
    let refl: serde_json::Value = serde_json::from_str(&out).expect("valid inspect json");
    assert_eq!(refl["compiler"], "r2r-zero-dsl");
    assert_eq!(refl["domain"], "core");
    assert_eq!(refl["root_keyword"], "core");
    assert_eq!(refl["unit_name"], "hello_core");

    // 4. Build --emit-only and verify zero-dependency #![no_std] artifacts + manifest
    let out_dir = dir.join("emitted");
    let out_s = out_dir.to_str().unwrap();
    let (code, out, err) = run_r2r(&["build", spec_s, "--emit-only", "-o", out_s]);
    assert_eq!(code, 0, "build core failed: stderr={err}");
    assert!(out.contains("emitted"), "out={out}");
    for expected in ["Cargo.toml", "src/lib.rs", "tests/laws.rs", "r2r-manifest.json"] {
        assert!(out_dir.join(expected).is_file(), "missing emitted file {expected}");
    }

    let cargo_toml = fs::read_to_string(out_dir.join("Cargo.toml")).unwrap();
    assert!(cargo_toml.contains("[dependencies]"), "Cargo.toml:\n{cargo_toml}");
    let deps_body: Vec<&str> = cargo_toml
        .split("[dependencies]")
        .nth(1)
        .unwrap_or("")
        .lines()
        .take_while(|line| !line.trim_start().starts_with('['))
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .collect();
    assert!(deps_body.is_empty(), "expected empty [dependencies], got {deps_body:?}");

    let lib_rs = fs::read_to_string(out_dir.join("src/lib.rs")).unwrap();
    assert!(lib_rs.contains("#![no_std]"), "src/lib.rs missing #![no_std]:\n{lib_rs}");
    assert!(
        lib_rs.contains("#![forbid(unsafe_code)]"),
        "src/lib.rs missing #![forbid(unsafe_code)]:\n{lib_rs}"
    );
    assert!(lib_rs.contains("#[cfg(kani)]"), "src/lib.rs missing #[cfg(kani)]:\n{lib_rs}");

    let manifest_raw = fs::read_to_string(out_dir.join("r2r-manifest.json")).unwrap();
    let manifest: serde_json::Value = serde_json::from_str(&manifest_raw).expect("valid manifest");
    assert_eq!(manifest["compiler"], "r2r-zero-dsl");
    assert!(manifest_raw.contains("sha256"), "manifest missing sha256");
    assert!(manifest_raw.contains("sha384"), "manifest missing sha384");

    let (code, _out, err) = run_r2r(&["verify", out_s]);
    assert_eq!(code, 0, "verify emitted core failed: stderr={err}");

    // 5. LIVE offline cargo test under RUSTFLAGS=-Dwarnings on emitted zero-dependency crate
    let cargo_out = Command::new("cargo")
        .args(["test", "--offline"])
        .current_dir(&out_dir)
        .env("RUSTFLAGS", "-Dwarnings --check-cfg=cfg(kani)")
        .env("CARGO_TARGET_DIR", dir.join("emitted-target"))
        .output()
        .expect("spawn cargo test --offline on emitted zero-core crate");
    assert!(
        cargo_out.status.success(),
        "emitted #![no_std] crate failed cargo test --offline:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&cargo_out.stdout),
        String::from_utf8_lossy(&cargo_out.stderr),
    );
}

#[test]
fn zero_core_domains_doctor_and_fips_pqc() {
    let dir = temp_dir("zero-core-catalog");
    let dir_s = dir.to_str().unwrap();

    let (code, _out, err) = run_r2r(&["new", "core", "fips_core", "-o", dir_s]);
    assert_eq!(code, 0, "new core failed: stderr={err}");
    let spec_path = dir.join("fips_core.rbst");
    let spec_s = spec_path.to_str().unwrap();

    // 1. --fips --pqc passes on clean core spec
    let (code, out, err) = run_r2r(&["check", spec_s, "--fips", "--pqc", "--pure"]);
    assert_eq!(code, 0, "check --fips --pqc failed: stderr={err}");
    assert!(out.contains("r2r-zero-dsl"), "out={out}");

    // 2. domains directory scan lists r2r-zero-dsl / core as native
    let (code, scan_out, err) = run_r2r(&["domains", dir_s]);
    assert_eq!(code, 0, "domains scan failed: stderr={err}");
    assert!(scan_out.contains("r2r-zero-dsl"), "scan_out={scan_out}");
    assert!(scan_out.contains("domain=core"), "scan_out={scan_out}");
    assert!(scan_out.contains("engine=native"), "scan_out={scan_out}");

    // 3. doctor --format json lists r2r-zero-dsl with root "core"
    let (code, doc_out, err) = run_r2r(&["doctor", "--format", "json"]);
    assert_eq!(code, 0, "doctor --format json failed: stderr={err}");
    let doc: serde_json::Value = serde_json::from_str(&doc_out).expect("valid doctor json");
    let zc_entry = doc["domains"]
        .as_array()
        .expect("domains array")
        .iter()
        .find(|d| d["gem"] == "r2r-zero-dsl")
        .expect("r2r-zero-dsl entry in doctor json");
    assert_eq!(zc_entry["engine"], "native");
    assert_eq!(zc_entry["domain"], "core");
    assert_eq!(zc_entry["roots"], serde_json::json!(["core"]));
}
