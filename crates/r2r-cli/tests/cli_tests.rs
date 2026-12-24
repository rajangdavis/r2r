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
        .join("r2r-cli-tests")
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
fn self_hosted_main_rs_matches_r2r_clap_output() {
    let src = include_str!("../cli.rbst");
    let ir = r2r_clap::read("cli.rbst", src).expect("r2r-clap must parse cli.rbst");
    let generated = r2r_clap::emit::main_rs(&ir);
    let checked_in = include_str!("../src/main.rs");

    if generated != checked_in {
        let gen_lines: Vec<&str> = generated.lines().collect();
        let chk_lines: Vec<&str> = checked_in.lines().collect();
        let max = gen_lines.len().max(chk_lines.len());
        let mut first_diff = String::new();
        for i in 0..max {
            if gen_lines.get(i) != chk_lines.get(i) {
                first_diff = format!(
                    "first diff at line {}:\n  checked_in: {:?}\n  generated:  {:?}",
                    i + 1,
                    chk_lines.get(i),
                    gen_lines.get(i)
                );
                break;
            }
        }
        panic!(
            "src/main.rs is out of sync with cli.rbst ({first_diff})\n===GENERATED_MAIN_RS_START===\n{generated}===GENERATED_MAIN_RS_END==="
        );
    }
}

#[test]
fn native_check_text_json_profile_and_pure() {
    let calc = fixtures_root().join("clap_dsl/examples/calc.rbst");
    let goldcrest = fixtures_root().join("clap_dsl/examples/goldcrest.rbst");
    let calc_s = calc.to_str().unwrap();
    let gold_s = goldcrest.to_str().unwrap();
    let no_rb = [("R2R_NO_RUBY_FALLBACK", "1")];

    // Text check
    let (code, out, err) = run_r2r(&["check", calc_s], &no_rb, &[]);
    assert_eq!(code, 0, "stderr={err}");
    assert!(out.contains("ok:"), "out={out}");
    assert!(out.contains("r2r-clap"), "out={out}");
    assert!(out.contains("fp=r2r1:"), "out={out}");

    // Pure check on pure example passes
    let (code, _out, err) = run_r2r(&["check", calc_s, "--pure"], &no_rb, &[]);
    assert_eq!(code, 0, "stderr={err}");

    // JSON + profile on goldcrest
    let (code, out, err) = run_r2r(
        &["check", gold_s, "--format", "json", "--profile"],
        &no_rb,
        &[],
    );
    assert_eq!(code, 0, "stderr={err}");
    let v: serde_json::Value = serde_json::from_str(&out).expect("valid check json");
    assert_eq!(v["ok"], true);
    assert_eq!(v["compiler"], "r2r-clap");
    assert!(v["schema_fp"].as_str().unwrap().starts_with("r2r1:"));
    assert!(
        v["profile"]["phases"]
            .as_array()
            .is_some_and(|p| !p.is_empty()),
        "expected non-empty profile phases: {v}"
    );

    // Refusal fixture fails cleanly with diagnostic
    let refusals_dir = fixtures_root().join("clap_dsl/test/refusals");
    let mut refusal_files: Vec<PathBuf> = fs::read_dir(&refusals_dir)
        .expect("read refusals dir")
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.extension().and_then(|s| s.to_str()) == Some("rbst"))
        .collect();
    refusal_files.sort();
    let refusal = refusal_files.first().expect("at least one refusal fixture");
    let (code, _out, err) = run_r2r(&["check", refusal.to_str().unwrap()], &no_rb, &[]);
    assert_ne!(code, 0, "expected refusal to fail");
    assert!(!err.trim().is_empty(), "expected diagnostic on stderr");

    // Temp .rbst with rust_item passes normally and fails --pure with E-INV-RUST-ESCAPE
    let dir = temp_dir("pure-check");
    let impure = dir.join("impure.rbst");
    fs::write(
        &impure,
        r#"cli "impure", version: "0.1.0" do
  rust_item "fn _unused_helper() {}"
  command :hi do
    run do
      "hi"
    end
  end
end
"#,
    )
    .expect("write impure.rbst");
    let impure_s = impure.to_str().unwrap();

    let (code, _out, err) = run_r2r(&["check", impure_s], &no_rb, &[]);
    assert_eq!(code, 0, "impure without --pure should succeed; stderr={err}");

    let (code, _out, err) = run_r2r(&["check", impure_s, "--pure"], &no_rb, &[]);
    assert_ne!(code, 0, "impure with --pure must fail");
    assert!(
        err.contains("E-INV-RUST-ESCAPE"),
        "expected E-INV-RUST-ESCAPE in stderr, got: {err}"
    );
}

#[test]
fn native_inspect_reflection_and_schema_fp() {
    let goldcrest = fixtures_root().join("clap_dsl/examples/goldcrest.rbst");
    let gold_s = goldcrest.to_str().unwrap();
    let no_rb = [("R2R_NO_RUBY_FALLBACK", "1")];

    // Text output
    let (code, out, err) = run_r2r(&["inspect", gold_s], &no_rb, &[]);
    assert_eq!(code, 0, "stderr={err}");
    assert!(out.contains("r2r-clap"), "out={out}");
    assert!(out.contains("r2r1:"), "out={out}");
    assert!(out.contains("entrypoints:"), "out={out}");

    // JSON + profile output
    let (code, out, err) = run_r2r(
        &["inspect", gold_s, "--format", "json", "--profile"],
        &no_rb,
        &[],
    );
    assert_eq!(code, 0, "stderr={err}");
    let v: serde_json::Value = serde_json::from_str(&out).expect("valid inspect json");
    assert!(v["schema_fp"].as_str().unwrap().starts_with("r2r1:"));
    assert_eq!(v["compiler"], "r2r-clap");
    assert_eq!(v["entrypoints"].as_array().unwrap().len(), 3);
    assert_eq!(v["helpers"].as_array().unwrap().len(), 10);
    assert_eq!(v["laws"].as_array().unwrap().len(), 5);
    assert!(
        v["profile"]["phases"]
            .as_array()
            .is_some_and(|p| !p.is_empty()),
        "expected profile phases in inspect json: {v}"
    );
}

#[test]
fn native_build_emit_only_and_live_locked_cargo_test() {
    let calc = fixtures_root().join("clap_dsl/examples/calc.rbst");
    let calc_s = calc.to_str().unwrap();
    let out_dir = temp_dir("build-calc");
    let out_s = out_dir.to_str().unwrap();
    let no_rb = [("R2R_NO_RUBY_FALLBACK", "1")];

    let (code, out, err) = run_r2r(
        &["build", calc_s, "-o", out_s, "--emit-only", "--profile"],
        &no_rb,
        &[],
    );
    assert_eq!(code, 0, "stderr={err}");
    assert!(out.contains("emitted"), "out={out}");
    assert!(out.contains("4 written, 0 unchanged"), "out={out}");
    assert!(out.contains("profile:"), "out={out}");
    assert!(out.contains("write_files"), "out={out}");
    assert!(out_dir.join("Cargo.toml").is_file());
    assert!(out_dir.join("src/main.rs").is_file());
    assert!(out_dir.join("Cargo.lock").is_file());
    assert!(out_dir.join("r2r-manifest.json").is_file());

    // Second emit preserves existing unchanged files
    let (code, out2, err) = run_r2r(
        &["build", calc_s, "-o", out_s, "--emit-only"],
        &no_rb,
        &[],
    );
    assert_eq!(code, 0, "stderr={err}");
    assert!(out2.contains("0 written, 4 unchanged"), "out2={out2}");

    // Compile and test the emitted crate with --locked
    let base = std::env::var_os("CARGO_TARGET_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| std::env::temp_dir().join("r2r-cli-emitted"));
    let shared_target = base.join("emitted-smoke");
    let cargo_out = Command::new("cargo")
        .args(["test", "--locked", "--target-dir"])
        .arg(&shared_target)
        .current_dir(&out_dir)
        .env("RUSTFLAGS", "-Dwarnings")
        .output()
        .expect("spawn cargo test --locked");
    assert!(
        cargo_out.status.success(),
        "cargo test --locked failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&cargo_out.stdout),
        String::from_utf8_lossy(&cargo_out.stderr),
    );
}

#[test]
fn native_doctor_packs_new_domains_and_version() {
    let no_rb = [("R2R_NO_RUBY_FALLBACK", "1")];

    let (code, out, err) = run_r2r(&["doctor"], &no_rb, &[]);
    assert_eq!(code, 0, "stderr={err}");
    assert!(out.contains("r2r doctor"), "out={out}");
    assert!(out.contains("rustc"), "out={out}");
    assert!(out.contains("cargo"), "out={out}");
    assert!(out.contains("clap_dsl"), "out={out}");

    let (code, out, err) = run_r2r(&["doctor", "--format", "json"], &no_rb, &[]);
    assert_eq!(code, 0, "stderr={err}");
    let doc: serde_json::Value = serde_json::from_str(&out).expect("valid doctor json");
    assert_eq!(doc["engine"], "native");
    assert_eq!(doc["ok"], true);
    let domains = doc["domains"].as_array().unwrap();
    assert_eq!(domains.len(), 15);
    assert!(domains.iter().any(|d| d["gem"] == "r2r-compose"), "doctor must include r2r-compose: {doc}");

    let (code, out, err) = run_r2r(&["packs", "--format", "json"], &no_rb, &[]);
    assert_eq!(code, 0, "stderr={err}");
    let packs: serde_json::Value = serde_json::from_str(&out).expect("valid packs json");
    assert_eq!(packs.as_array().unwrap().len(), 8);

    let dir = temp_dir("scaffold");
    let dir_s = dir.to_str().unwrap();
    let (code, out, err) = run_r2r(&["new", "cli", "demo_tool", "-o", dir_s], &no_rb, &[]);
    assert_eq!(code, 0, "stderr={err}");
    let created = dir.join("demo_tool.rbst");
    assert!(created.is_file(), "expected {}", created.display());
    assert!(out.contains("demo_tool.rbst"), "out={out}");

    // Check newly scaffolded file natively!
    let (code, out, err) = run_r2r(&["check", created.to_str().unwrap()], &no_rb, &[]);
    assert_eq!(code, 0, "stderr={err}");
    assert!(out.contains("r2r-clap"), "out={out}");

    // Scan directory with domains command
    let (code, out, err) = run_r2r(&["domains", dir_s], &no_rb, &[]);
    assert_eq!(code, 0, "stderr={err}");
    assert!(out.contains("clap_dsl"), "out={out}");
    assert!(out.contains("demo_tool.rbst"), "out={out}");

    // Version
    let (code, out, err) = run_r2r(&["version"], &no_rb, &[]);
    assert_eq!(code, 0, "stderr={err}");
    assert_eq!(out, "r2r 0.2.1 (native)\n");
    let (code, flag_out, flag_err) = run_r2r(&["--version"], &no_rb, &[]);
    assert_eq!(code, 0, "stderr={flag_err}");
    assert!(flag_out.contains("0.2.1"), "flag_out={flag_out}");
}

#[test]
fn ruby_fallback_guard_and_delegation() {
    let dir = temp_dir("ruby-fallback");
    let model_file = dir.join("user_model.rbst");
    fs::write(
        &model_file,
        r#"model "User" do
  field :name, :string
end
"#,
    )
    .expect("write user_model.rbst");
    let model_s = model_file.to_str().unwrap();

    // Guard blocks Ruby fallback cleanly for non-native multi-file roots and lsp/dev commands
    let (code, _out, err) = run_r2r(&["check", model_s], &[("R2R_NO_RUBY_FALLBACK", "1")], &[]);
    assert_ne!(code, 0, "expected guard failure for non-native model root");
    assert!(
        err.contains("model") && err.contains("R2R_NO_RUBY_FALLBACK"),
        "unexpected guard stderr: {err}"
    );

    // Native r2r lsp JSON-RPC 2.0 stdio handshake (no Ruby fallback)
    use std::io::{BufRead, BufReader, Cursor, Read, Write};
    use std::process::Stdio;
    let frame = |msg: &serde_json::Value| -> String {
        let body = serde_json::to_string(msg).unwrap();
        format!("Content-Length: {}\r\n\r\n{body}", body.len())
    };
    let failing_law = "core \"lsp_cli_law\", version: \"0.1.0\" do\n  set :profile, :no_std_core\n  set :rust, :none\n  const :LIM, :u64, 5\n  law :tiny, cases: 32 do\n    forall :x, :u64, min: 0, max: 500\n    body do |x|\n      x < LIM\n    end\n  end\nend\n";
    let mut input = String::new();
    input.push_str(&frame(&serde_json::json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{}})));
    input.push_str(&frame(&serde_json::json!({"jsonrpc":"2.0","method":"initialized","params":{}})));
    input.push_str(&frame(&serde_json::json!({"jsonrpc":"2.0","method":"textDocument/didOpen","params":{"textDocument":{"uri":"file:///tmp/bad.rbst","text":"core \"broken\" do\n  def nope\n"}}})));
    input.push_str(&frame(&serde_json::json!({"jsonrpc":"2.0","method":"textDocument/didOpen","params":{"textDocument":{"uri":"file:///tmp/law.rbst","text":failing_law}}})));
    input.push_str(&frame(&serde_json::json!({"jsonrpc":"2.0","id":2,"method":"shutdown"})));
    input.push_str(&frame(&serde_json::json!({"jsonrpc":"2.0","method":"exit"})));

    let mut child = Command::new(r2r_bin())
        .arg("lsp")
        .env("R2R_NO_RUBY_FALLBACK", "1")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn r2r lsp");
    child.stdin.take().unwrap().write_all(input.as_bytes()).expect("write lsp frames");
    let lsp_out = child.wait_with_output().expect("wait r2r lsp");
    assert!(
        lsp_out.status.success(),
        "r2r lsp failed: stderr={}",
        String::from_utf8_lossy(&lsp_out.stderr)
    );
    let mut reader = BufReader::new(Cursor::new(lsp_out.stdout));
    let mut frames = Vec::new();
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line).unwrap() == 0 { break; }
        let trimmed = line.trim();
        if let Some(len_s) = trimmed.strip_prefix("Content-Length:") {
            let len: usize = len_s.trim().parse().unwrap();
            let mut blank = String::new();
            reader.read_line(&mut blank).unwrap();
            let mut body = vec![0u8; len];
            reader.read_exact(&mut body).unwrap();
            frames.push(serde_json::from_slice::<serde_json::Value>(&body).unwrap());
        }
    }
    assert_eq!(frames.len(), 4, "expected init + 2 diagnostics + shutdown frames: {frames:?}");
    assert_eq!(frames[0]["result"]["capabilities"]["textDocumentSync"], 1);
    assert!(frames[1]["params"]["diagnostics"][0]["code"].as_str().unwrap().starts_with("E-"));
    assert_eq!(frames[2]["params"]["diagnostics"][0]["code"], "L-TIER0-LAW");
    assert_eq!(frames[2]["params"]["diagnostics"][0]["range"]["start"]["line"], 4);
    assert_eq!(frames[3]["id"], 2);

}

#[test]
fn native_run_help_non_cargo_refusal_and_live_execution() {
    let no_rb = [("R2R_NO_RUBY_FALLBACK", "1")];

    // 1. `r2r run --help` exposes all documented options, flags, and passthrough args
    let (code, help_out, help_err) = run_r2r(&["run", "--help"], &no_rb, &[]);
    assert_eq!(code, 0, "run --help failed: stderr={help_err}");
    for needle in [
        "<FILE>",
        "--out",
        "--debug",
        "--pure",
        "--fips",
        "--pqc",
        "PASS",
    ] {
        assert!(
            help_out.contains(needle),
            "expected `{needle}` in `r2r run --help`:\n{help_out}"
        );
    }

    // 2. Standalone glsl_dsl shader emits artifacts without Cargo.toml -> clean refusal
    let dir = temp_dir("run-glsl-refusal");
    let shader_path = dir.join("pulse.rbst");
    fs::write(
        &shader_path,
        "shader \"pulse\" do\n  varying :v_uv, :vec2\n  uniform :u_time, :float, default: 0.0\n  fragment do\n    vec4(v_uv.x, v_uv.y, 0.5 + 0.5 * sin(u_time), 1.0)\n  end\nend\n",
    )
    .expect("write pulse.rbst");
    let shader_s = shader_path.to_str().unwrap();
    let (code, _out, err) = run_r2r(&["run", shader_s, "--debug"], &no_rb, &[]);
    assert_ne!(code, 0, "expected non-zero exit when running non-Cargo glsl_dsl shader");
    assert!(
        err.contains("requires a Cargo-emitting domain") && err.contains("emitted artifacts only"),
        "unexpected non-Cargo refusal stderr: {err}"
    );
    assert!(
        dir.join(".r2r-build").join("pulse").join("r2r-manifest.json").is_file(),
        "expected default .r2r-build/pulse artifacts to be emitted"
    );

    // 3. Pure clap_dsl .rbst file compiles to cached .r2r-build/<stem> and runs with forwarded args
    let run_dir = temp_dir("run-calc-live");
    let calc_copy = run_dir.join("calc_demo.rbst");
    fs::copy(fixtures_root().join("clap_dsl/examples/calc.rbst"), &calc_copy)
        .expect("copy calc.rbst");
    let calc_s = calc_copy.to_str().unwrap();

    let base = std::env::var_os("CARGO_TARGET_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| std::env::temp_dir().join("r2r-cli-emitted"));
    let shared_target = base.join("emitted-smoke");
    let target_s = shared_target.to_str().unwrap();
    let run_envs = [
        ("R2R_NO_RUBY_FALLBACK", "1"),
        ("CARGO_TARGET_DIR", target_s),
    ];

    let (code, out, err) = run_r2r(
        &["run", calc_s, "--debug", "--pure", "--", "add", "2", "3"],
        &run_envs,
        &[],
    );
    assert_eq!(code, 0, "r2r run calc_demo.rbst failed:\nstdout={out}\nstderr={err}");
    assert!(
        out.lines().any(|l| l.trim() == "5"),
        "expected forwarded `add 2 3` output `5` in stdout:\n{out}"
    );
    assert!(
        run_dir.join(".r2r-build").join("calc_demo").join("Cargo.toml").is_file(),
        "expected default cached build dir .r2r-build/calc_demo/Cargo.toml"
    );

    // Also verify explicit --out and forwarded --flags after `--`
    let custom_out = run_dir.join("custom-cache");
    let custom_s = custom_out.to_str().unwrap();
    let (code, out_ver, err_ver) = run_r2r(
        &["run", calc_s, "--debug", "-o", custom_s, "--", "--version"],
        &run_envs,
        &[],
    );
    assert_eq!(
        code, 0,
        "r2r run with -o and -- --version failed:\nstdout={out_ver}\nstderr={err_ver}"
    );
    assert!(
        out_ver.contains("calc"),
        "expected compiled binary --version output to mention calc:\n{out_ver}"
    );
    assert!(
        custom_out.join("Cargo.toml").is_file(),
        "expected explicit -o build dir Cargo.toml"
    );
}
#[test]
fn lsp_stdio_flag_handshake_and_version() {
    use std::io::{BufRead, BufReader, Cursor, Read, Write};
    use std::process::Stdio;

    let frame = |msg: &serde_json::Value| -> String {
        let body = serde_json::to_string(msg).unwrap();
        format!("Content-Length: {}\r\n\r\n{body}", body.len())
    };
    let mut input = String::new();
    input.push_str(&frame(&serde_json::json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{}})));
    input.push_str(&frame(&serde_json::json!({"jsonrpc":"2.0","method":"initialized","params":{}})));
    input.push_str(&frame(&serde_json::json!({"jsonrpc":"2.0","id":2,"method":"shutdown"})));
    input.push_str(&frame(&serde_json::json!({"jsonrpc":"2.0","method":"exit"})));

    let mut child = Command::new(r2r_bin())
        .args(["lsp", "--stdio"])
        .env("R2R_NO_RUBY_FALLBACK", "1")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn r2r lsp --stdio");
    child.stdin.take().unwrap().write_all(input.as_bytes()).expect("write lsp frames");
    let lsp_out = child.wait_with_output().expect("wait r2r lsp --stdio");
    assert!(lsp_out.status.success(), "r2r lsp --stdio failed: stderr={}", String::from_utf8_lossy(&lsp_out.stderr));

    let mut reader = BufReader::new(Cursor::new(lsp_out.stdout));
    let mut frames = Vec::new();
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line).unwrap() == 0 { break; }
        if let Some(len_s) = line.trim().strip_prefix("Content-Length:") {
            let len: usize = len_s.trim().parse().unwrap();
            let mut blank = String::new();
            reader.read_line(&mut blank).unwrap();
            let mut body = vec![0u8; len];
            reader.read_exact(&mut body).unwrap();
            frames.push(serde_json::from_slice::<serde_json::Value>(&body).unwrap());
        }
    }
    assert_eq!(frames.len(), 2, "expected init + shutdown frames: {frames:?}");
    assert_eq!(frames[0]["result"]["serverInfo"]["name"], "r2r-lsp");
    assert_eq!(frames[0]["result"]["serverInfo"]["version"], "0.2.1");
    assert_eq!(frames[1]["id"], 2);
}

#[test]
fn new_scaffolds_valid_web_siblings_server_and_compose() {
    let no_rb = [("R2R_NO_RUBY_FALLBACK", "1")];
    let dir = temp_dir("new-siblings");
    let dir_s = dir.to_str().unwrap();

    let cases = [
        ("http", "edge_http", "http \"edge_http\""),
        ("hyper", "edge_hyper", "http \"edge_hyper\""),
        ("middleware", "web_mw", "middleware \"web_mw\""),
        ("tower", "web_tower", "middleware \"web_tower\""),
        ("views", "app_views", "views \"app_views\""),
        ("html", "app_html", "views \"app_html\""),
        ("sql", "notes_sql", "sql \"notes_sql\""),
        ("jobs", "notify_jobs", "jobs \"notify_jobs\""),
        ("server", "api_srv", "server \"api_srv\""),
    ];
    for (domain, name, expected_root) in cases {
        let (code, out, err) = run_r2r(&["new", domain, name, "-o", dir_s], &no_rb, &[]);
        assert_eq!(code, 0, "r2r new {domain} {name} failed: out={out} stderr={err}");
        let path = dir.join(format!("{name}.rbst"));
        let src = fs::read_to_string(&path).expect("read scaffolded file");
        assert!(src.contains(expected_root), "domain={domain} missing `{expected_root}` in:\n{src}");
        let (ccode, cout, cerr) = run_r2r(&["check", path.to_str().unwrap(), "--pure"], &no_rb, &[]);
        assert_eq!(ccode, 0, "r2r check --pure failed for {domain}/{name}: out={cout} stderr={cerr}\nsrc:\n{src}");
    }

    let compose_dir = temp_dir("new-compose");
    let compose_s = compose_dir.to_str().unwrap();
    let (code, out, err) = run_r2r(&["new", "compose", "demo_app", "-o", compose_s], &no_rb, &[]);
    assert_eq!(code, 0, "r2r new compose failed: out={out} stderr={err}");
    let compose_path = compose_dir.join("demo_app.rbst");
    let compose_src = fs::read_to_string(&compose_path).expect("read compose scaffold");
    assert!(compose_src.contains("compose :demo_app"), "compose_src={compose_src}");
    fs::write(compose_dir.join("cli.rbst"), "cli \"demo_cli\", version: \"0.1.0\" do\n  command :status do\n    run do\n      \"ok\"\n    end\n  end\nend\n").unwrap();
    fs::write(compose_dir.join("core.rbst"), "core \"demo_core\", version: \"0.1.0\" do\n  step :ping, returns: :string, effects: [:pure] do\n    param :msg, :string\n  end\nend\n").unwrap();
    let (ccode, cout, cerr) = run_r2r(&["check", compose_path.to_str().unwrap()], &no_rb, &[]);
    assert_eq!(ccode, 0, "r2r check compose failed: out={cout} stderr={cerr}");
}

#[test]
fn native_dev_help_non_cargo_refusal_and_once_build() {
    let no_rb = [("R2R_NO_RUBY_FALLBACK", "1")];
    let (code, help_out, help_err) = run_r2r(&["dev", "--help"], &no_rb, &[]);
    assert_eq!(code, 0, "dev --help failed: stderr={help_err}");
    for needle in ["<FILE>", "--out", "--release"] {
        assert!(help_out.contains(needle), "missing `{needle}` in `r2r dev --help`:\n{help_out}");
    }

    let dir = temp_dir("dev-glsl-refusal");
    let shader = dir.join("pulse.rbst");
    fs::write(&shader, "shader \"pulse\" do\n  varying :v_uv, :vec2\n  fragment do\n    vec4(v_uv.x, v_uv.y, 0.5, 1.0)\n  end\nend\n").unwrap();
    let (code, _out, err) = run_r2r(&["dev", shader.to_str().unwrap()], &no_rb, &[]);
    assert_ne!(code, 0, "expected non-zero exit for non-Cargo glsl_dsl shader");
    assert!(err.contains("requires a Cargo-emitting domain"), "unexpected stderr: {err}");

    let dev_dir = temp_dir("dev-calc-once");
    let calc_copy = dev_dir.join("calc_demo.rbst");
    fs::copy(fixtures_root().join("clap_dsl/examples/calc.rbst"), &calc_copy).unwrap();
    let base = std::env::var_os("CARGO_TARGET_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| std::env::temp_dir().join("r2r-cli-emitted"));
    let shared_target = base.join("emitted-smoke");
    let dev_envs = [
        ("R2R_NO_RUBY_FALLBACK", "1"),
        ("R2R_DEV_ONCE", "1"),
        ("CARGO_TARGET_DIR", shared_target.to_str().unwrap()),
    ];
    let (code, out, err) = run_r2r(&["dev", calc_copy.to_str().unwrap()], &dev_envs, &[]);
    assert_eq!(code, 0, "r2r dev failed:\nstdout={out}\nstderr={err}");
    assert!(out.contains("r2r dev ready:"), "expected ready line in stdout:\n{out}");
    let bin = shared_target.join("debug").join(format!("calc{}", std::env::consts::EXE_SUFFIX));
    assert!(bin.is_file(), "expected built binary at {}", bin.display());
}
