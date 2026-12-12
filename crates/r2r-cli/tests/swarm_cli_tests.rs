use std::collections::BTreeMap;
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
        .join("r2r-cli-swarm-tests")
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

#[test]
fn doctor_reports_all_native_domains_and_pqc_flags() {
    let no_rb = [("R2R_NO_RUBY_FALLBACK", "1")];

    // Default doctor JSON: omits fips/pqc, lists all 15/15 native domain compilers
    let (code, plain_json, err) = run_r2r(&["doctor", "--format", "json"], &no_rb, &[]);
    assert_eq!(code, 0, "stderr={err}");
    let plain_doc: serde_json::Value =
        serde_json::from_str(&plain_json).expect("valid doctor json");
    assert_eq!(plain_doc["ok"], true, "doc={plain_doc}");
    assert!(plain_doc.get("fips").is_none(), "default JSON omits fips");
    assert!(plain_doc.get("pqc").is_none(), "default JSON omits pqc");

    let mut engines: BTreeMap<String, String> = BTreeMap::new();
    for d in plain_doc["domains"].as_array().expect("domains array") {
        let gem = d["gem"].as_str().expect("gem").to_string();
        let engine = d["engine"].as_str().expect("engine").to_string();
        engines.insert(gem, engine);
    }
    assert_eq!(engines.len(), 15);
    for native_gem in [
        "clap_dsl",
        "jiff_dsl",
        "glsl_dsl",
        "fframes_dsl",
        "r2r-zero-dsl",
        "r2r-midir",
        "r2r-audio",
        "r2r-dsp",
        "r2r-slm",
        "ratatui_dsl",
        "rmcp_dsl",
        "gpui_dsl",
        "r2r-nsh",
        "axum_dsl",
        "r2r-compose",
    ] {
        assert_eq!(
            engines.get(native_gem).map(String::as_str),
            Some("native"),
            "expected {native_gem} to be native; engines={engines:?}"
        );
    }

    // Text mode with --pqc
    let (code, text_out, err) = run_r2r(&["doctor", "--pqc"], &no_rb, &[]);
    assert_eq!(code, 0, "stderr={err}");
    assert!(text_out.contains("pqc:"), "text_out={text_out}");
    assert!(!text_out.contains("\nfips:\n"), "text_out={text_out}");
    assert!(
        text_out.contains("compiler_ready: true"),
        "text_out={text_out}"
    );
    assert!(text_out.contains("kat_passed: true"), "text_out={text_out}");
    assert!(
        text_out.contains("policy_gates_passed: true"),
        "text_out={text_out}"
    );
    assert!(
        text_out.contains("lockfile_clean: true"),
        "text_out={text_out}"
    );
    assert!(
        text_out.contains("lockfile_audit: passed=true"),
        "text_out={text_out}"
    );
    assert!(
        text_out.contains("X25519MLKEM768"),
        "text_out={text_out}"
    );

    // JSON mode with --pqc
    let (code, json_out, err) = run_r2r(&["doctor", "--pqc", "--format", "json"], &no_rb, &[]);
    assert_eq!(code, 0, "stderr={err}");
    let doc: serde_json::Value =
        serde_json::from_str(&json_out).expect("valid doctor --pqc json");
    assert_eq!(doc["ok"], true, "doc={doc}");
    assert!(doc.get("fips").is_none(), "fips omitted when only --pqc");
    let pqc = &doc["pqc"];
    assert_eq!(pqc["compiler_ready"], true, "pqc={pqc}");
    assert_eq!(pqc["kat_passed"], true, "pqc={pqc}");
    assert_eq!(pqc["policy_gates_passed"], true, "pqc={pqc}");
    assert_eq!(pqc["lockfile_clean"], true, "pqc={pqc}");
    assert!(pqc["lockfile_error"].is_null(), "pqc={pqc}");
    assert!(
        pqc["lockfile_path"]
            .as_str()
            .is_some_and(|p| p.ends_with("Cargo.lock")),
        "expected workspace Cargo.lock path, got {:?}",
        pqc["lockfile_path"]
    );
    assert_eq!(pqc["lockfile_audit"]["passed"], true, "pqc={pqc}");
    assert!(
        pqc["lockfile_audit"]["packages_scanned"]
            .as_u64()
            .unwrap_or(0)
            > 0,
        "pqc={pqc}"
    );
    let checks = pqc["checks"].as_array().expect("pqc checks array");
    assert!(!checks.is_empty(), "expected non-empty PQC KAT/gate checks");
    assert!(
        checks
            .iter()
            .any(|c| c["name"] == "sha384_kat_empty" && c["passed"] == true),
        "expected passing sha384_kat_empty check: {checks:?}"
    );
    let stack = pqc["recommended_stack"]
        .as_str()
        .expect("recommended_stack string");
    assert!(stack.contains("FIPS 203 ML-KEM-768/1024"), "stack={stack}");
    assert!(stack.contains("X25519MLKEM768"), "stack={stack}");

    // Combined --fips --pqc in both text and JSON modes
    let (code, both_text, err) = run_r2r(&["doctor", "--fips", "--pqc"], &no_rb, &[]);
    assert_eq!(code, 0, "stderr={err}");
    assert!(both_text.contains("fips:"), "both_text={both_text}");
    assert!(both_text.contains("pqc:"), "both_text={both_text}");

    let (code, both_json, err) = run_r2r(
        &["doctor", "--fips", "--pqc", "--format", "json"],
        &no_rb,
        &[],
    );
    assert_eq!(code, 0, "stderr={err}");
    let both_doc: serde_json::Value =
        serde_json::from_str(&both_json).expect("valid doctor --fips --pqc json");
    assert_eq!(both_doc["ok"], true, "both_doc={both_doc}");
    assert_eq!(both_doc["fips"]["compiler_ready"], true);
    assert_eq!(both_doc["pqc"]["compiler_ready"], true);
}

#[test]
fn check_and_build_pqc_flags_refusals_allowlist_and_manifest() {
    let no_rb = [("R2R_NO_RUBY_FALLBACK", "1")];
    let calc = fixtures_root().join("clap_dsl/examples/calc.rbst");
    let calc_s = calc.to_str().unwrap();

    // Clean CLI passes check --pqc
    let (code, out, err) = run_r2r(&["check", calc_s, "--pqc"], &no_rb, &[]);
    assert_eq!(code, 0, "stderr={err}");
    assert!(out.contains("ok:"), "out={out}");

    // build --pqc --emit-only records policy.pqc_strict == true in r2r-manifest.json
    let out_dir = temp_dir("build-pqc-calc");
    let out_s = out_dir.to_str().unwrap();
    let (code, _out, err) = run_r2r(
        &["build", calc_s, "-o", out_s, "--emit-only", "--pqc"],
        &no_rb,
        &[],
    );
    assert_eq!(code, 0, "stderr={err}");
    let manifest_raw =
        fs::read_to_string(out_dir.join("r2r-manifest.json")).expect("read r2r-manifest.json");
    let manifest: serde_json::Value =
        serde_json::from_str(&manifest_raw).expect("parse r2r-manifest.json");
    assert_eq!(manifest["policy"]["pqc_strict"], true, "manifest={manifest}");
    assert_eq!(
        manifest["policy"]["fips_strict"], false,
        "manifest={manifest}"
    );
    assert_eq!(manifest["lockfile_present"], true, "manifest={manifest}");

    let dir = temp_dir("pqc-fixtures");

    // Non-native multi-file root "model" fails closed under check --pqc and build --pqc
    let web_rbst = dir.join("demo_model.rbst");
    fs::write(
        &web_rbst,
        r#"model "DemoModel" do
  field :name, :string
end
"#,
    )
    .unwrap();
    let web_s = web_rbst.to_str().unwrap();

    let (code, _out, err) = run_r2r(&["check", web_s, "--pqc"], &[], &["R2R_NO_RUBY_FALLBACK"]);
    assert_ne!(code, 0, "check --pqc must fail closed on non-native domain");
    assert!(err.contains("--pqc") && err.contains("native"), "stderr={err}");

    let web_out = dir.join("web-out");
    let (code, _out, err) = run_r2r(
        &[
            "build",
            web_s,
            "-o",
            web_out.to_str().unwrap(),
            "--emit-only",
            "--pqc",
        ],
        &[],
        &["R2R_NO_RUBY_FALLBACK"],
    );
    assert_ne!(code, 0, "build --pqc must fail closed on non-native domain");
    assert!(err.contains("--pqc") && err.contains("native"), "stderr={err}");
    assert!(!web_out.exists(), "failed non-native build must not create out dir");

    // Refuses Shor-vulnerable `rsa` crate under --pqc with E-PQC-CRATE
    let rsa_rbst = dir.join("bad_rsa.rbst");
    fs::write(
        &rsa_rbst,
        r#"cli "bad_rsa", version: "0.1.0" do
  rust_crate "rsa", "0.9"

  command :ping do
    run do
      "pong"
    end
  end
end
"#,
    )
    .unwrap();
    let rsa_s = rsa_rbst.to_str().unwrap();
    let (code, _out, err) = run_r2r(&["check", rsa_s], &no_rb, &[]);
    assert_eq!(code, 0, "rsa crate allowed without --pqc; stderr={err}");
    let (code, _out, err) = run_r2r(&["check", rsa_s, "--pqc"], &no_rb, &[]);
    assert_ne!(code, 0, "expected E-PQC-CRATE for rsa under --pqc");
    assert!(err.contains("E-PQC-CRATE"), "stderr={err}");

    // Refuses Grover-weakened Sha256 token under build --pqc with E-PQC-ALGO
    let sha256_rbst = dir.join("bad_sha256.rbst");
    let sha256_out = dir.join("bad-sha256-out");
    fs::write(
        &sha256_rbst,
        r#"cli "bad_sha256", version: "0.1.0" do
  rust_item 'fn weak_hash() -> String { let _ = Sha256::digest(b"msg"); String::new() }'
  rust_fn :weak_hash, args: %i[], returns: :string

  command :ping do
    run do
      weak_hash()
    end
  end
end
"#,
    )
    .unwrap();
    let (code, _out, err) = run_r2r(
        &[
            "build",
            sha256_rbst.to_str().unwrap(),
            "-o",
            sha256_out.to_str().unwrap(),
            "--emit-only",
            "--pqc",
        ],
        &no_rb,
        &[],
    );
    assert_ne!(code, 0, "expected E-PQC-ALGO for Sha256 under --pqc");
    assert!(err.contains("E-PQC-ALGO"), "stderr={err}");
    assert!(
        !sha256_out.exists(),
        "failed --pqc build must not write output files"
    );

    // Accepts hybrid PQ TLS 1.3 token X25519MLKEM768 under --pqc
    let hybrid_rbst = dir.join("hybrid_ok.rbst");
    let hybrid_out = dir.join("hybrid-out");
    fs::write(
        &hybrid_rbst,
        r#"cli "hybrid_ok", version: "0.1.0" do
  rust_item 'fn kx_name() -> String { let _ = stringify!(X25519MLKEM768); String::from("X25519MLKEM768") }'
  rust_fn :kx_name, args: %i[], returns: :string

  command :kx do
    run do
      kx_name()
    end
  end
end
"#,
    )
    .unwrap();
    let hybrid_s = hybrid_rbst.to_str().unwrap();
    let (code, _out, err) = run_r2r(&["check", hybrid_s, "--pqc"], &no_rb, &[]);
    assert_eq!(
        code, 0,
        "X25519MLKEM768 must be allowlisted under check --pqc; stderr={err}"
    );
    let (code, _out, err) = run_r2r(
        &[
            "build",
            hybrid_s,
            "-o",
            hybrid_out.to_str().unwrap(),
            "--emit-only",
            "--pqc",
        ],
        &no_rb,
        &[],
    );
    assert_eq!(
        code, 0,
        "X25519MLKEM768 must be allowlisted under build --pqc; stderr={err}"
    );
    assert!(hybrid_out.join("r2r-manifest.json").is_file());
}

#[test]
fn newly_native_jiff_glsl_and_ratatui_domains_work_end_to_end() {
    let no_rb = [("R2R_NO_RUBY_FALLBACK", "1")];
    let root = fixtures_root();

    let cases = [
        (
            "jiff",
            "jiff_dsl/examples/billing_sla.rbst",
            "r2r-jiff",
            "core",
            "Cargo.toml",
        ),
        (
            "glsl",
            "glsl_dsl/examples/acid_fbm.rbst",
            "r2r-glsl",
            "gpu",
            "manifest.json",
        ),
        (
            "ratatui",
            "ratatui_dsl/examples/counter.rbst",
            "r2r-ratatui",
            "terminal",
            "Cargo.toml",
        ),
    ];

    for (label, rel_path, expected_compiler, expected_domain, expected_file) in cases {
        let path = root.join(rel_path);
        assert!(path.is_file(), "missing example fixture {}", path.display());
        let path_s = path.to_str().unwrap();

        // 1. Native check
        let (code, out, err) = run_r2r(&["check", path_s], &no_rb, &[]);
        assert_eq!(code, 0, "{label} check failed: stderr={err}");
        assert!(out.contains("ok:"), "{label} check out={out}");
        assert!(out.contains(expected_compiler), "{label} check out={out}");
        assert!(out.contains("fp=r2r1:"), "{label} check out={out}");

        // 2. Native inspect --format json
        let (code, out, err) = run_r2r(&["inspect", path_s, "--format", "json"], &no_rb, &[]);
        assert_eq!(code, 0, "{label} inspect failed: stderr={err}");
        let v: serde_json::Value =
            serde_json::from_str(&out).unwrap_or_else(|e| panic!("{label} inspect json: {e}\n{out}"));
        assert_eq!(v["compiler"], expected_compiler, "{label} inspect={v}");
        assert_eq!(v["domain"], expected_domain, "{label} inspect={v}");
        assert!(
            v["schema_fp"]
                .as_str()
                .is_some_and(|s| s.starts_with("r2r1:")),
            "{label} inspect schema_fp={:?}",
            v["schema_fp"]
        );

        // 3. Native build --emit-only (including r2r-manifest.json)
        let out_dir = temp_dir(&format!("build-{label}"));
        let (code, out, err) = run_r2r(
            &[
                "build",
                path_s,
                "-o",
                out_dir.to_str().unwrap(),
                "--emit-only",
            ],
            &no_rb,
            &[],
        );
        assert_eq!(code, 0, "{label} build --emit-only failed: stderr={err}");
        assert!(out.contains("emitted"), "{label} build out={out}");
        assert!(
            out_dir.join(expected_file).is_file(),
            "{label} expected emitted file {} in {}",
            expected_file,
            out_dir.display()
        );
        let manifest_path = out_dir.join("r2r-manifest.json");
        assert!(
            manifest_path.is_file(),
            "{label} expected r2r-manifest.json in {}",
            out_dir.display()
        );
        let manifest: serde_json::Value = serde_json::from_str(
            &fs::read_to_string(&manifest_path).expect("read r2r-manifest.json"),
        )
        .expect("parse r2r-manifest.json");
        assert_eq!(manifest["manifest_version"], 1);
        assert_eq!(manifest["compiler"], expected_compiler);
        assert!(
            manifest["artifacts"]
                .as_array()
                .is_some_and(|a| !a.is_empty()),
            "{label} expected non-empty artifacts in manifest: {manifest}"
        );
    }

    // Native r2r build on a shader (no Cargo.toml) without --emit-only emits bundle without running cargo build
    let glsl_path = root.join("glsl_dsl/examples/acid_fbm.rbst");
    let glsl_direct_out = temp_dir("build-glsl-direct");
    let (code, out, err) = run_r2r(
        &[
            "build",
            glsl_path.to_str().unwrap(),
            "-o",
            glsl_direct_out.to_str().unwrap(),
        ],
        &no_rb,
        &[],
    );
    assert_eq!(code, 0, "glsl build without --emit-only failed: stderr={err}");
    assert!(out.contains("emitted"), "glsl direct build out={out}");
    assert!(
        glsl_direct_out.join("manifest.json").is_file(),
        "expected manifest.json in {}",
        glsl_direct_out.display()
    );
    assert!(
        glsl_direct_out.join("shader.wgsl").is_file(),
        "expected shader.wgsl in {}",
        glsl_direct_out.display()
    );
    assert!(
        glsl_direct_out.join("r2r-manifest.json").is_file(),
        "expected r2r-manifest.json in {}",
        glsl_direct_out.display()
    );

    // Dynamic inspect error hint lists all 14 registered native domain compiler crates
    let dir = temp_dir("inspect-non-native");
    let model = dir.join("demo_model.rbst");
    fs::write(&model, "model \"DemoModel\" do\nend\n").unwrap();
    let (code, _out, err) = run_r2r(&["inspect", model.to_str().unwrap()], &no_rb, &[]);
    assert_ne!(code, 0, "inspect on non-native multi-file model must fail");
    for d in [
        "r2r-clap",
        "r2r-jiff",
        "r2r-glsl",
        "r2r-ratatui",
        "r2r-rmcp",
        "r2r-slm",
        "r2r-gpui",
        "r2r-nsh",
        "r2r-axum",
        "r2r-hyper",
        "r2r-tower",
        "r2r-sql",
        "r2r-html",
        "r2r-jobs",
    ] {
        assert!(
            err.contains(d),
            "expected dynamic inspect hint to list {d}, got: {err}"
        );
    }
}
