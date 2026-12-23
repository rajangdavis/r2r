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
        .join("r2r-cli-superpowers-tests")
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
fn native_rmcp_and_gpui_check_inspect_build_and_new() {
    let mcp_example = fixtures_root().join("rmcp_dsl/examples/add.rbst");
    let gpui_example = fixtures_root().join("gpui_dsl/examples/inbox.rbst");

    let cases = [
        ("rmcp", mcp_example, "r2r-rmcp", "ai"),
        ("gpui", gpui_example, "r2r-gpui", "gpu"),
    ];

    for (label, path, expected_compiler, expected_domain) in cases {
        let path_s = path.to_str().unwrap();

        let (code, out, err) = run_r2r(&["check", path_s]);
        assert_eq!(code, 0, "{label} check failed: stderr={err}");
        assert!(out.contains(expected_compiler), "{label} check out={out}");
        assert!(out.contains("fp=r2r1:"), "{label} check out={out}");

        let (code, out, err) = run_r2r(&["inspect", path_s, "--format", "json"]);
        assert_eq!(code, 0, "{label} inspect failed: stderr={err}");
        let v: serde_json::Value = serde_json::from_str(&out).expect("valid inspect json");
        assert_eq!(v["compiler"], expected_compiler);
        assert_eq!(v["domain"], expected_domain);
        assert!(v["schema_fp"].as_str().unwrap().starts_with("r2r1:"));

        let out_dir = temp_dir(&format!("build-{label}"));
        let out_s = out_dir.to_str().unwrap();
        let (code, out, err) = run_r2r(&["build", path_s, "-o", out_s, "--emit-only"]);
        assert_eq!(code, 0, "{label} build failed: stderr={err}");
        assert!(out.contains("emitted"), "{label} build out={out}");
        assert!(out_dir.join("Cargo.toml").is_file());
        assert!(out_dir.join("src/main.rs").is_file());
        assert!(out_dir.join("r2r-manifest.json").is_file());
    }

    // Scaffolded starters for mcp & ui check natively with zero Ruby fallback
    let dir = temp_dir("new-native-mcp-ui");
    let dir_s = dir.to_str().unwrap();
    for (domain, name, expected) in [("mcp", "demo_mcp", "r2r-rmcp"), ("ui", "demo_ui", "r2r-gpui")] {
        let (code, _out, err) = run_r2r(&["new", domain, name, "-o", dir_s]);
        assert_eq!(code, 0, "new {domain} failed: stderr={err}");
        let file = dir.join(format!("{name}.rbst"));
        let (code, out, err) = run_r2r(&["check", file.to_str().unwrap()]);
        assert_eq!(code, 0, "check scaffolded {domain} failed: stderr={err}");
        assert!(out.contains(expected), "out={out}");
    }
}

#[test]
fn build_sandbox_emits_multidigest_manifest_and_profiles_and_verify_enforces_integrity() {
    let calc = fixtures_root().join("clap_dsl/examples/calc.rbst");
    let calc_s = calc.to_str().unwrap();
    let out_dir = temp_dir("build-sandbox-verify");
    let out_s = out_dir.to_str().unwrap();

    let (code, out, err) = run_r2r(&["build", calc_s, "-o", out_s, "--emit-only", "--sandbox"]);
    assert_eq!(code, 0, "build --sandbox failed: stderr={err}");
    assert!(out.contains("sandbox:"), "expected sandbox summary: {out}");

    // Verify manifest contains algorithm-tagged sha256 + sha384 multi-digests
    let manifest_path = out_dir.join("r2r-manifest.json");
    let manifest_raw = fs::read_to_string(&manifest_path).expect("read manifest");
    let manifest: serde_json::Value =
        serde_json::from_str(&manifest_raw).expect("parse manifest json");
    let unit_name = manifest["unit_name"].as_str().expect("unit_name");
    let artifacts = manifest["artifacts"].as_array().expect("artifacts");
    assert!(!artifacts.is_empty());
    for art in artifacts {
        let digests = art["digests"].as_object().expect("digests map");
        assert!(digests.contains_key("sha256"), "missing sha256 digest: {art}");
        assert!(digests.contains_key("sha384"), "missing sha384 digest: {art}");
        assert_eq!(digests["sha384"].as_str().unwrap().len(), 96);
    }

    // Verify sandbox artifacts were emitted
    let service_file = out_dir.join(format!("sandbox/{unit_name}.service"));
    let seccomp_file = out_dir.join("sandbox/seccomp.json");
    let wasi_file = out_dir.join("sandbox/wasi-capabilities.json");
    assert!(service_file.is_file(), "missing {}", service_file.display());
    assert!(seccomp_file.is_file(), "missing {}", seccomp_file.display());
    assert!(wasi_file.is_file(), "missing {}", wasi_file.display());
    let wasi_json: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&wasi_file).unwrap()).expect("valid wasi json");
    assert!(wasi_json.is_object(), "wasi json={wasi_json}");

    // r2r verify <out_dir> (default text + JSON)
    let (code, out, err) = run_r2r(&["verify", out_s]);
    assert_eq!(code, 0, "verify dir failed: stderr={err}");
    assert!(out.contains("verified:"), "out={out}");
    assert!(out.contains("sha256 + sha384"), "out={out}");

    let (code, out, err) = run_r2r(&["verify", manifest_path.to_str().unwrap(), "--format", "json"]);
    assert_eq!(code, 0, "verify manifest json failed: stderr={err}");
    let vj: serde_json::Value = serde_json::from_str(&out).expect("valid verify json");
    assert_eq!(vj["verified"], true);
    assert!(vj["mismatches"].as_array().unwrap().is_empty());
    assert!(vj["schema_fp"].as_str().unwrap().starts_with("r2r1:"));

    // r2r verify <out_dir> --receipt
    let (code, receipt, err) = run_r2r(&["verify", out_s, "--receipt"]);
    assert_eq!(code, 0, "verify --receipt failed: stderr={err}");
    assert!(receipt.contains("RECEIPT") || receipt.contains("r2r"), "receipt={receipt}");

    // r2r verify <out_dir> --html (deterministic, zero <script, ends cleanly with </html>, contains sha384:)
    let (code, html, err) = run_r2r(&["verify", out_s, "--html"]);
    assert_eq!(code, 0, "verify --html failed: stderr={err}");
    assert!(html.trim_start().starts_with("<!DOCTYPE html>"), "html={html}");
    assert!(html.trim_end().ends_with("</html>"), "HTML receipt must end cleanly with </html>: {html}");
    assert!(
        !html.to_ascii_lowercase().contains("<script"),
        "HTML receipt must contain zero <script tags"
    );
    assert!(html.contains("sha384:"), "HTML receipt must display sha384 multi-digests");

    // r2r verify <file.rbst> --kani
    let (code, kani_out, err) = run_r2r(&["verify", calc_s, "--kani"]);
    assert_eq!(code, 0, "verify --kani failed: stderr={err}");
    assert!(kani_out.contains("[kani]"), "kani_out={kani_out}");
    assert!(kani_out.contains("#[cfg(kani)]"), "kani_out={kani_out}");

    // r2r verify <file.rbst> --kani --html embeds .pcc-block inside HTML with zero trailing text
    let (code, kani_html, err) = run_r2r(&["verify", calc_s, "--kani", "--html"]);
    assert_eq!(code, 0, "verify --kani --html failed: stderr={err}");
    assert!(kani_html.trim_start().starts_with("<!DOCTYPE html>"), "kani_html={kani_html}");
    assert!(kani_html.trim_end().ends_with("</html>"), "trailing text after </html>: {kani_html}");
    assert!(kani_html.contains("pcc-block"), "missing .pcc-block card: {kani_html}");
    assert!(kani_html.contains("Kani Bounded Harnesses"), "missing Kani PCC block: {kani_html}");
    assert!(!kani_html.to_ascii_lowercase().contains("<script"), "zero <script tags");

    // Tamper refusal: mutating an emitted file MUST make r2r verify fail non-zero!
    let main_rs = out_dir.join("src/main.rs");
    let mut contents = fs::read_to_string(&main_rs).expect("read src/main.rs");
    contents.push_str("\n// tampered\n");
    fs::write(&main_rs, contents).expect("write tampered src/main.rs");

    let (code, _out, err) = run_r2r(&["verify", out_s]);
    assert_ne!(code, 0, "tampered artifact must fail verify non-zero");
    assert!(
        err.contains("sha256") || err.contains("sha384") || err.contains("mismatch"),
        "expected digest mismatch diagnostic: {err}"
    );
}

#[test]
fn grammar_emits_valid_core_and_reflection_gbnf() {
    // Core GBNF
    let (code, core_gbnf, err) = run_r2r(&["grammar", "--gbnf"]);
    assert_eq!(code, 0, "grammar --gbnf failed: stderr={err}");
    assert!(core_gbnf.contains("root ::="), "core_gbnf={core_gbnf}");

    // Core GBNF with --root
    let (code, mcp_root_gbnf, err) = run_r2r(&["grammar", "--gbnf", "--root", "mcp"]);
    assert_eq!(code, 0, "grammar --root mcp failed: stderr={err}");
    assert!(mcp_root_gbnf.contains("root ::="), "mcp_root_gbnf={mcp_root_gbnf}");
    assert!(mcp_root_gbnf.contains("mcp"), "mcp_root_gbnf={mcp_root_gbnf}");

    // Reflection-specialized GBNF for a .rbst file
    let add_mcp = fixtures_root().join("rmcp_dsl/examples/add.rbst");
    let (code, refl_gbnf, err) = run_r2r(&["grammar", "--gbnf", add_mcp.to_str().unwrap()]);
    assert_eq!(code, 0, "grammar <file.rbst> failed: stderr={err}");
    assert!(refl_gbnf.contains("root ::="), "refl_gbnf={refl_gbnf}");
    assert!(refl_gbnf.contains("CalcParams"), "refl_gbnf={refl_gbnf}");
}

#[test]
fn schema_diff_detects_identical_and_breaking_evolution_for_rbst_and_json() {
    let dir = temp_dir("schema-diff");
    let v1 = dir.join("v1.rbst");
    let v2_breaking = dir.join("v2_breaking.rbst");

    fs::write(
        &v1,
        r#"mcp "calc", version: "0.1.0" do
  params :Args do
    field :a, :i32
    field :b, :i32
  end

  tool :add, params: :Args, description: "Add" do
    body do |a, b|
      (a + b).to_s
    end
  end

  transport :stdio
end
"#,
    )
    .unwrap();

    fs::write(
        &v2_breaking,
        r#"mcp "calc", version: "0.2.0" do
  params :Args do
    field :a, :i32
  end

  tool :add, params: :Args, description: "Add" do
    body do |a|
      a.to_s
    end
  end

  transport :stdio
end
"#,
    )
    .unwrap();

    let v1_s = v1.to_str().unwrap();
    let v2_s = v2_breaking.to_str().unwrap();

    // Identical .rbst comparison
    let (code, out, err) = run_r2r(&["schema-diff", v1_s, v1_s]);
    assert_eq!(code, 0, "schema-diff identical failed: stderr={err}");
    assert!(out.contains("IDENTICAL"), "out={out}");

    // Breaking .rbst comparison (text)
    let (code, out, err) = run_r2r(&["schema-diff", v1_s, v2_s]);
    assert_eq!(code, 0, "schema-diff breaking text failed: stderr={err}");
    assert!(out.contains("BREAKING"), "out={out}");

    // JSON input comparison using inspect --format json outputs
    let (c1, j1, e1) = run_r2r(&["inspect", v1_s, "--format", "json"]);
    assert_eq!(c1, 0, "inspect v1 failed: {e1}");
    let (c2, j2, e2) = run_r2r(&["inspect", v2_s, "--format", "json"]);
    assert_eq!(c2, 0, "inspect v2 failed: {e2}");

    let j1_path = dir.join("v1.json");
    let j2_path = dir.join("v2.json");
    fs::write(&j1_path, j1).unwrap();
    fs::write(&j2_path, j2).unwrap();

    let (code, diff_json, err) = run_r2r(&[
        "schema-diff",
        j1_path.to_str().unwrap(),
        j2_path.to_str().unwrap(),
        "--format",
        "json",
    ]);
    assert_eq!(code, 0, "schema-diff json failed: stderr={err}");
    let dj: serde_json::Value = serde_json::from_str(&diff_json).expect("valid schema-diff json");
    assert_eq!(dj["identical"], false);
    assert_eq!(dj["compatible"], false);
    assert_eq!(dj["breaking"], true);
    assert!(
        !dj["changes"].as_array().unwrap().is_empty(),
        "expected breaking changes in json: {dj}"
    );
}

fn run_r2r_with_env(args: &[&str], envs: &[(&str, &str)]) -> (i32, String, String) {
    let mut cmd = Command::new(r2r_bin());
    cmd.args(args).env("R2R_NO_RUBY_FALLBACK", "1");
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

#[test]
fn verify_kani_strict_and_non_strict_ledgers_fail_closed() {
    let calc = fixtures_root().join("clap_dsl/examples/calc.rbst");
    let calc_s = calc.to_str().unwrap();

    let (code, out, err) = run_r2r(&["verify", calc_s, "--kani", "--format", "json"]);
    assert_eq!(code, 0, "verify --kani json failed: stderr={err}");
    let v: serde_json::Value = serde_json::from_str(&out).expect("valid kani verify json");
    assert_eq!(v["verified"], false, "non-strict emitted_unproved must never claim verified=true: {v}");
    assert_eq!(v["kani_status"].as_str(), Some("emitted_unproved"), "v={v}");
    assert_eq!(
        v["pcc_ledger"]["kani"]["status"].as_str(),
        Some("emitted_unproved"),
        "v={v}"
    );
    assert!(
        v["kani_note"]
            .as_str()
            .is_some_and(|n| n.contains("emitted_unproved")),
        "v={v}"
    );

    let (code, _out, err) = run_r2r_with_env(
        &["verify", calc_s, "--kani", "--strict"],
        &[("R2R_SIMULATE_NO_KANI", "1")],
    );
    assert_ne!(code, 0, "--kani --strict must fail closed when kani missing");
    assert!(
        err.contains("fail-closed") && err.contains("cargo-kani"),
        "err={err}"
    );

    let (code, _out, err) = run_r2r_with_env(
        &["verify", calc_s, "--kani", "--strict", "--format", "json"],
        &[("R2R_SIMULATE_NO_KANI", "1")],
    );
    assert_ne!(code, 0, "--kani --strict --format json must fail closed");
    let json_start = err.find('{').unwrap_or_else(|| panic!("expected JSON error in stderr: {err}"));
    let vj: serde_json::Value =
        serde_json::from_str(&err[json_start..]).expect("valid fail-closed JSON");
    assert_eq!(vj["verified"], false, "vj={vj}");
    assert_eq!(vj["kani_status"].as_str(), Some("toolchain_missing"), "vj={vj}");
    assert_eq!(
        vj["pcc_ledger"]["kani"]["status"].as_str(),
        Some("toolchain_missing"),
        "vj={vj}"
    );

    let (code, _out, err) = run_r2r(&["verify", calc_s, "--strict"]);
    assert_ne!(code, 0, "--strict without --anneal or --kani must fail closed");
    assert!(err.contains("--anneal") && err.contains("--kani"), "err={err}");

    let dir = temp_dir("kani-empty-strict");
    let empty_spec = dir.join("empty_laws.rbst");
    fs::write(
        &empty_spec,
        r#"cli "no_laws", version: "0.1.0" do
  command :ping, about: "Ping" do
    run do
      "pong"
    end
  end
end
"#,
    )
    .unwrap();
    let (code, _out, err) = run_r2r(&["verify", empty_spec.to_str().unwrap(), "--kani", "--strict"]);
    assert_ne!(code, 0, "--kani --strict with 0 harnesses must fail closed");
    assert!(err.contains("0 #[kani::proof] harnesses emitted"), "err={err}");

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mock_dir = temp_dir("kani-mock-bin");
        let fail_script = mock_dir.join("mock_kani_fail.sh");
        fs::write(
            &fail_script,
            "#!/bin/sh\nif [ \"$1\" = \"--version\" ]; then echo 'kani 0.61.0'; exit 0; fi\necho 'simulated kani counterexample' >&2\nexit 1\n",
        )
        .unwrap();
        fs::set_permissions(&fail_script, fs::Permissions::from_mode(0o755)).unwrap();
        let (code, _out, err) = run_r2r_with_env(
            &["verify", calc_s, "--kani", "--strict", "--format", "json"],
            &[("R2R_KANI_BIN", fail_script.to_str().unwrap())],
        );
        assert_ne!(code, 0, "--kani --strict must fail closed on non-zero kani exit");
        let js = err.find('{').unwrap_or_else(|| panic!("expected JSON on failed kani: {err}"));
        let vf: serde_json::Value = serde_json::from_str(&err[js..]).expect("valid fail JSON");
        assert_eq!(vf["verified"], false, "vf={vf}");
        assert_eq!(vf["kani_status"].as_str(), Some("failed"), "vf={vf}");
        assert_eq!(vf["pcc_ledger"]["kani"]["status"].as_str(), Some("failed"), "vf={vf}");

        let ok_script = mock_dir.join("mock_kani_ok.sh");
        fs::write(
            &ok_script,
            "#!/bin/sh\nif [ \"$1\" = \"--version\" ]; then echo 'kani 0.61.0'; exit 0; fi\necho 'Checking harness kani_ok...'\necho '1 of 1 cover properties satisfied'\necho 'VERIFICATION:- SUCCESSFUL'\nexit 0\n",
        )
        .unwrap();
        fs::set_permissions(&ok_script, fs::Permissions::from_mode(0o755)).unwrap();
        let (code, out, err) = run_r2r_with_env(
            &["verify", calc_s, "--kani", "--strict", "--format", "json"],
            &[("R2R_KANI_BIN", ok_script.to_str().unwrap())],
        );
        assert_eq!(code, 0, "--kani --strict should succeed when kani proves: stderr={err}");
        let vp: serde_json::Value = serde_json::from_str(&out).expect("valid proved JSON");
        assert_eq!(vp["verified"], true, "vp={vp}");
        assert_eq!(vp["kani_status"].as_str(), Some("proved"), "vp={vp}");
        assert_eq!(vp["pcc_ledger"]["kani"]["status"].as_str(), Some("proved"), "vp={vp}");

        let vacuous_script = mock_dir.join("mock_kani_unsat.sh");
        fs::write(
            &vacuous_script,
            "#!/bin/sh\nif [ \"$1\" = \"--version\" ]; then echo 'kani 0.61.0'; exit 0; fi\necho 'Status: UNSATISFIABLE'\necho '0 of 1 cover properties satisfied'\necho 'VERIFICATION:- SUCCESSFUL'\nexit 0\n",
        )
        .unwrap();
        fs::set_permissions(&vacuous_script, fs::Permissions::from_mode(0o755)).unwrap();
        let (code, _out, err) = run_r2r_with_env(
            &["verify", calc_s, "--kani", "--strict", "--format", "json"],
            &[("R2R_KANI_BIN", vacuous_script.to_str().unwrap())],
        );
        assert_ne!(code, 0, "--kani --strict must fail closed on UNSATISFIABLE / 0 cover properties");
        let js2 = err.find('{').unwrap_or_else(|| panic!("expected JSON on vacuous kani: {err}"));
        let vv: serde_json::Value = serde_json::from_str(&err[js2..]).expect("valid vacuous JSON");
        assert_eq!(vv["verified"], false, "vv={vv}");
        assert_eq!(vv["kani_status"].as_str(), Some("failed"), "vv={vv}");

        let empty_run_script = mock_dir.join("mock_kani_zero.sh");
        fs::write(
            &empty_run_script,
            "#!/bin/sh\nif [ \"$1\" = \"--version\" ]; then echo 'kani 0.61.0'; exit 0; fi\nexit 0\n",
        )
        .unwrap();
        fs::set_permissions(&empty_run_script, fs::Permissions::from_mode(0o755)).unwrap();
        let (code, _out, err) = run_r2r_with_env(
            &["verify", calc_s, "--kani", "--strict", "--format", "json"],
            &[("R2R_KANI_BIN", empty_run_script.to_str().unwrap())],
        );
        assert_ne!(code, 0, "--kani --strict must fail closed when 0 harnesses executed");
        let js3 = err.find('{').unwrap_or_else(|| panic!("expected JSON on 0-harness kani: {err}"));
        let vz: serde_json::Value = serde_json::from_str(&err[js3..]).expect("valid zero JSON");
        assert_eq!(vz["verified"], false, "vz={vz}");
        assert_eq!(vz["kani_status"].as_str(), Some("failed"), "vz={vz}");
    }
}
