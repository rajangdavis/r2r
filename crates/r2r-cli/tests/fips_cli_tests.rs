use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

fn fixtures_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../test/fixtures")
}

fn r2r_bin() -> &'static str {
    env!("CARGO_BIN_EXE_r2r")
}

fn temp_dir(label: &str) -> PathBuf {
    let n = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let base = std::env::var_os("CARGO_TARGET_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(std::env::temp_dir);
    let dir = base
        .join("r2r-cli-fips-tests")
        .join(format!("{label}-{}-{n}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create test temp dir");
    dir
}

fn run_r2r(args: &[&str], envs: &[(&str, &str)], remove_envs: &[&str]) -> (i32, String, String) {
    let mut cmd = Command::new(r2r_bin());
    cmd.args(args);
    for key in remove_envs {
        cmd.env_remove(key);
    }
    for (k, v) in envs {
        cmd.env(k, v);
    }
    let out = cmd
        .output()
        .unwrap_or_else(|e| panic!("failed to run r2r {:?}: {e}", args));
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

fn is_64_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

#[test]
fn doctor_fips_text_and_json_pass_kats_and_runtime_lockfile_audit() {
    let no_rb = [("R2R_NO_RUBY_FALLBACK", "1")];

    // Backward-compatible default JSON omits `fips`
    let (code, plain_json, err) = run_r2r(&["doctor", "--format", "json"], &no_rb, &[]);
    assert_eq!(code, 0, "stderr={err}");
    let plain_doc: serde_json::Value = serde_json::from_str(&plain_json).expect("valid doctor json");
    assert!(plain_doc.get("fips").is_none(), "default doctor JSON should omit fips");

    // Text mode with --fips
    let (code, text_out, err) = run_r2r(&["doctor", "--fips"], &no_rb, &[]);
    assert_eq!(code, 0, "stderr={err}");
    assert!(text_out.contains("fips:"), "text_out={text_out}");
    assert!(text_out.contains("compiler_ready: true"), "text_out={text_out}");
    assert!(text_out.contains("kat_passed: true"), "text_out={text_out}");
    assert!(text_out.contains("policy_gates_passed: true"), "text_out={text_out}");
    assert!(text_out.contains("lockfile_audit: passed=true"), "text_out={text_out}");
    assert!(text_out.contains("host_kernel_fips:"), "text_out={text_out}");
    assert!(text_out.contains("(advisory)"), "text_out={text_out}");
    assert!(text_out.contains("aws-lc-rs"), "text_out={text_out}");

    // JSON mode with --fips
    let (code, json_out, err) = run_r2r(&["doctor", "--fips", "--format", "json"], &no_rb, &[]);
    assert_eq!(code, 0, "stderr={err}");
    let doc: serde_json::Value = serde_json::from_str(&json_out).expect("valid doctor --fips json");
    assert_eq!(doc["ok"], true, "doc={doc}");
    let fips = &doc["fips"];
    assert_eq!(fips["compiler_ready"], true, "fips={fips}");
    assert_eq!(fips["kat_passed"], true, "fips={fips}");
    assert_eq!(fips["policy_gates_passed"], true, "fips={fips}");
    assert!(
        !fips["checks"].as_array().expect("checks array").is_empty(),
        "expected non-empty KAT/policy checks"
    );
    assert!(
        fips["lockfile_path"].as_str().is_some_and(|p| p.ends_with("Cargo.lock")),
        "expected workspace Cargo.lock path, got {:?}",
        fips["lockfile_path"]
    );
    let audit = &fips["lockfile_audit"];
    assert_eq!(audit["passed"], true, "audit={audit}");
    assert!(
        audit["packages_scanned"].as_u64().unwrap_or(0) > 0,
        "expected scanned packages > 0, audit={audit}"
    );
    assert!(
        audit["violations"].as_array().expect("violations array").is_empty(),
        "expected zero violations, audit={audit}"
    );
    assert!(
        matches!(
            fips["host_kernel_fips"].as_str(),
            Some("enabled" | "disabled" | "unavailable")
        ),
        "unexpected host_kernel_fips: {:?}",
        fips["host_kernel_fips"]
    );
}

#[test]
fn check_fips_and_in_file_settings() {
    let no_rb = [("R2R_NO_RUBY_FALLBACK", "1")];
    let calc = fixtures_root().join("clap_dsl/examples/calc.rbst");
    let calc_s = calc.to_str().unwrap();

    // calc.rbst passes --fips cleanly
    let (code, out, err) = run_r2r(&["check", calc_s, "--fips"], &no_rb, &[]);
    assert_eq!(code, 0, "stderr={err}");
    assert!(out.contains("ok:"), "out={out}");

    let dir = temp_dir("check-settings");

    // In-file `set :fips, :strict` + banned crate fails with E-FIPS-CRATE without --fips flag
    let bad_crate = dir.join("bad_crate.rbst");
    fs::write(
        &bad_crate,
        r#"cli "bad_crate", version: "0.1.0" do
  set :fips, :strict
  rust_crate "md5", "0.7"

  command :ping do
    run do
      "pong"
    end
  end
end
"#,
    )
    .unwrap();
    let (code, _out, err) = run_r2r(&["check", bad_crate.to_str().unwrap()], &no_rb, &[]);
    assert_ne!(code, 0, "expected E-FIPS-CRATE failure");
    assert!(err.contains("E-FIPS-CRATE"), "stderr={err}");

    // In-file `set :rust, :none` + rust_item fails with E-INV-RUST-ESCAPE without --pure flag
    let bad_pure = dir.join("bad_pure.rbst");
    fs::write(
        &bad_pure,
        r#"cli "bad_pure", version: "0.1.0" do
  set :rust, :none
  rust_item 'fn helper_x() -> String { String::from("x") }'
  rust_fn :helper_x, args: %i[], returns: :string

  command :ping do
    run do
      helper_x()
    end
  end
end
"#,
    )
    .unwrap();
    let (code, _out, err) = run_r2r(&["check", bad_pure.to_str().unwrap()], &no_rb, &[]);
    assert_ne!(code, 0, "expected E-INV-RUST-ESCAPE failure");
    assert!(err.contains("E-INV-RUST-ESCAPE"), "stderr={err}");

    // Non-native multi-file root with --fips fails closed cleanly without falling back to Ruby
    let non_native = dir.join("demo_model.rbst");
    fs::write(
        &non_native,
        r#"model "DemoModel" do
  field :name, :string
end
"#,
    )
    .unwrap();
    let (code, _out, err) = run_r2r(
        &["check", non_native.to_str().unwrap(), "--fips"],
        &[],
        &["R2R_NO_RUBY_FALLBACK"],
    );
    assert_ne!(code, 0, "expected --fips on non-native domain to fail closed");
    assert!(err.contains("--fips"), "stderr={err}");
    assert!(err.contains("native"), "stderr={err}");
}

#[test]
fn build_always_emits_manifest_and_fips_build_works_on_calc() {
    let no_rb = [("R2R_NO_RUBY_FALLBACK", "1")];
    let calc = fixtures_root().join("clap_dsl/examples/calc.rbst");
    let calc_s = calc.to_str().unwrap();
    let out_dir = temp_dir("build-fips-calc");
    let out_s = out_dir.to_str().unwrap();

    // First build with --fips succeeds on calc.rbst (proptest dev-dep allowed by runtime lockfile audit)
    let (code, out, err) = run_r2r(
        &["build", calc_s, "-o", out_s, "--emit-only", "--fips"],
        &no_rb,
        &[],
    );
    assert_eq!(code, 0, "stderr={err}");
    assert!(out.contains("4 written, 0 unchanged"), "out={out}");

    let manifest_path = out_dir.join("r2r-manifest.json");
    assert!(manifest_path.is_file(), "expected r2r-manifest.json");
    let manifest_raw = fs::read_to_string(&manifest_path).expect("read r2r-manifest.json");
    let manifest: serde_json::Value =
        serde_json::from_str(&manifest_raw).expect("valid r2r-manifest.json");

    assert_eq!(manifest["manifest_version"], 1);
    assert_eq!(manifest["policy"]["fips_strict"], true);
    assert!(
        manifest["schema_fp"]
            .as_str()
            .is_some_and(|s| s.starts_with("r2r1:")),
        "schema_fp={:?}",
        manifest["schema_fp"]
    );
    assert_eq!(manifest["laws_witness"]["non_vacuous"], true);
    assert_eq!(manifest["lockfile_present"], true);
    assert_eq!(manifest["lockfile_audit"]["passed"], true);
    let artifacts = manifest["artifacts"].as_array().expect("artifacts array");
    assert_eq!(artifacts.len(), 3, "artifacts={artifacts:?}");
    for art in artifacts {
        let sha = art["sha256"].as_str().expect("artifact sha256");
        assert!(is_64_hex(sha), "expected 64-hex sha256, got {sha:?}");
    }

    // Second build is 100% deterministic: 0 written, 4 unchanged
    let (code, out2, err) = run_r2r(
        &["build", calc_s, "-o", out_s, "--emit-only", "--fips"],
        &no_rb,
        &[],
    );
    assert_eq!(code, 0, "stderr={err}");
    assert!(out2.contains("0 written, 4 unchanged"), "out2={out2}");

    // Failing --fips build with banned algo token writes nothing to output directory
    let bad_dir = temp_dir("build-fips-bad-algo");
    let bad_rbst = bad_dir.join("bad_algo.rbst");
    let bad_out = bad_dir.join("emitted");
    fs::write(
        &bad_rbst,
        r#"cli "bad_algo", version: "0.1.0" do
  rust_item "fn bad() { let _ = SmallRng::from_entropy(); }"

  command :ping do
    run do
      "pong"
    end
  end
end
"#,
    )
    .unwrap();
    let (code, _out, err) = run_r2r(
        &[
            "build",
            bad_rbst.to_str().unwrap(),
            "-o",
            bad_out.to_str().unwrap(),
            "--emit-only",
            "--fips",
        ],
        &no_rb,
        &[],
    );
    assert_ne!(code, 0, "expected E-FIPS-ALGO failure");
    assert!(err.contains("E-FIPS-ALGO"), "stderr={err}");
    assert!(
        !bad_out.exists(),
        "failed --fips build must not write any files to {}",
        bad_out.display()
    );
}

#[test]
fn inspect_manifest_text_and_json() {
    let no_rb = [("R2R_NO_RUBY_FALLBACK", "1")];
    let calc = fixtures_root().join("clap_dsl/examples/calc.rbst");
    let calc_s = calc.to_str().unwrap();

    // Text mode
    let (code, text_out, err) = run_r2r(&["inspect", calc_s, "--manifest"], &no_rb, &[]);
    assert_eq!(code, 0, "stderr={err}");
    assert!(text_out.contains("schema_fp: r2r1:"), "text_out={text_out}");
    assert!(text_out.contains("laws_witness:"), "text_out={text_out}");
    assert!(text_out.contains("non_vacuous=true"), "text_out={text_out}");
    assert!(text_out.contains("lockfile_audit: passed=true"), "text_out={text_out}");
    assert!(text_out.contains("artifacts (3):"), "text_out={text_out}");

    // JSON mode
    let (code, json_out, err) = run_r2r(
        &["inspect", calc_s, "--manifest", "--format", "json"],
        &no_rb,
        &[],
    );
    assert_eq!(code, 0, "stderr={err}");
    let doc: serde_json::Value = serde_json::from_str(&json_out).expect("valid inspect manifest json");
    assert_eq!(doc["manifest_version"], 1);
    assert!(
        doc["schema_fp"]
            .as_str()
            .is_some_and(|s| s.starts_with("r2r1:")),
        "schema_fp={:?}",
        doc["schema_fp"]
    );
    assert_eq!(doc["laws_witness"]["non_vacuous"], true);
    assert_eq!(doc["lockfile_audit"]["passed"], true);
    assert_eq!(doc["artifacts"].as_array().expect("artifacts").len(), 3);
    assert!(doc.get("profile").is_none());

    // JSON mode with --profile includes profile alongside flattened manifest
    let (code, prof_json, err) = run_r2r(
        &["inspect", calc_s, "--manifest", "--profile", "--format", "json"],
        &no_rb,
        &[],
    );
    assert_eq!(code, 0, "stderr={err}");
    let prof_doc: serde_json::Value =
        serde_json::from_str(&prof_json).expect("valid inspect manifest+profile json");
    assert_eq!(prof_doc["manifest_version"], 1);
    assert!(prof_doc["profile"].is_object(), "expected profile object");
}

#[test]
fn env_fips_strict_enforces_policy_and_doctor_fails_closed_on_bad_provenance() {
    let dir = temp_dir("env-fips-doctor-fail");
    let bad_crate = dir.join("bad_env_fips.rbst");
    fs::write(
        &bad_crate,
        r#"cli "bad_env_fips", version: "0.1.0" do
  rust_crate "md5", "0.7"
  command :ping do
    run do
      "pong"
    end
  end
end
"#,
    )
    .unwrap();
    let (code, _out, err) = run_r2r(
        &["check", bad_crate.to_str().unwrap()],
        &[("R2R_NO_RUBY_FALLBACK", "1"), ("R2R_FIPS", "strict")],
        &[],
    );
    assert_ne!(code, 0, "R2R_FIPS=strict must enforce E-FIPS-CRATE without --fips");
    assert!(err.contains("E-FIPS-CRATE"), "stderr={err}");

    // Bad local r2r-manifest.json in cwd makes r2r doctor fail closed (exit non-zero)
    fs::write(
        dir.join("r2r-manifest.json"),
        r#"{
  "manifest_version": 1,
  "r2r_version": "0.2.0",
  "compiler": "r2r-zero-dsl",
  "domain": "core",
  "root_keyword": "core",
  "unit_name": "bad_prov",
  "unit_version": "0.1.0",
  "source": "bad_prov.rbst",
  "schema_fp": "r2r1:0000",
  "policy": { "pure_dsl": true, "fips_strict": false, "pqc_strict": false, "forbid_vacuous_laws": true },
  "invariants_passed": [],
  "laws_witness": { "total_laws": 0, "property_laws": 0, "total_cases": 0, "non_vacuous": false },
  "crates": [],
  "lockfile_present": false,
  "lockfile_audit": null,
  "artifacts": []
}"#,
    )
    .unwrap();
    let out = Command::new(r2r_bin())
        .args(["doctor", "--format", "json"])
        .current_dir(&dir)
        .env("R2R_NO_RUBY_FALLBACK", "1")
        .output()
        .expect("run doctor");
    assert!(!out.status.success(), "doctor must exit non-zero on failing provenance");
    let stderr = String::from_utf8_lossy(&out.stderr);
    let js = stderr.find('{').unwrap_or_else(|| panic!("expected doctor JSON on stderr: {stderr}"));
    let doc: serde_json::Value = serde_json::from_str(&stderr[js..]).expect("valid doctor JSON");
    assert_eq!(doc["ok"], false, "doc={doc}");
    assert_eq!(doc["provenance"]["passed"], false, "doc={doc}");
}
