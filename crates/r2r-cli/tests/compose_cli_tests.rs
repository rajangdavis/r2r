use std::fs;
use std::path::{Path, PathBuf};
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
        .join("r2r-cli-compose-tests")
        .join(format!("{label}-{}-{n}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create test temp dir");
    dir
}

fn write_file(base: &Path, rel: &str, content: &str) -> PathBuf {
    let full = base.join(rel);
    if let Some(parent) = full.parent() {
        fs::create_dir_all(parent).expect("create parent dirs");
    }
    fs::write(&full, content).expect("write fixture");
    full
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

fn is_hex(s: &str, expected_len: usize) -> bool {
    s.len() == expected_len && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

const MCP_DAEMON_7400: &str = r#"mcp "daemon", version: "0.1.0" do
  setting :port, env: "DAEMON_PORT", type: :i64, default: 7400
  params :PingParams do
    field :msg, :string
  end
  tool :ping, params: :PingParams do
    body do |msg|
      "pong: #{msg}"
    end
  end
end
"#;

const MCP_SVC_A_7410: &str = r#"mcp "svc_a", version: "0.1.0" do
  setting :port, env: "SVC_A_PORT", type: :i64, default: 7410
  params :EmptyParams do
    field :tag, :string
  end
  tool :status, params: :EmptyParams do
  end
  tool :reload, params: :EmptyParams do
  end
end
"#;

const MCP_SVC_B_7411: &str = r#"mcp "svc_b", version: "0.1.0" do
  setting :port, env: "SVC_B_PORT", type: :i64, default: 7411
  params :EmptyParams do
    field :tag, :string
  end
  tool :metrics, params: :EmptyParams do
  end
  tool :reload, params: :EmptyParams do
  end
end
"#;

const UI_DESK: &str = r#"ui "desk" do
  state do
    field :count, :i64, default: 0
  end
  action :inc do
    @count = @count + 1
  end
  view :Main do
    column :size_full, p: 4 do
      text "Count: #{@count}"
      button "+1", on_click: :inc
    end
  end
end
"#;

const TUI_COCKPIT: &str = r#"tui "cockpit", backend: :buffer do
  state do
    field :count, :i64, default: 0
  end
  action :quit do
    quit!
  end
  key "q", :quit, always: true
  view :Main do
    vstack do
      text "Cockpit", len: 1
    end
  end
end
"#;

const CLI_REAL: &str = r#"cli "calc_cli", version: "0.1.0", about: "Calc CLI" do
  command :status, about: "Print status" do
    run do
      "ok"
    end
  end
end
"#;

const ZERO_CORE_CALC: &str = r#"core "calc_core", version: "0.1.0" do
  set :profile, :no_std_core
  set :rust, :none

  fn :add, returns: :i64 do
    param :a, :i64
    param :b, :i64
    body do |a, b|
      a + b
    end
  end
end
"#;

#[test]
fn compose_new_starter_and_domains_scan() {
    let dir = temp_dir("starter");
    let dir_s = dir.to_str().unwrap();

    let (code, out, err) = run_r2r(&["new", "compose", "studio_app", "-o", dir_s]);
    assert_eq!(code, 0, "r2r new compose failed: stdout={out} stderr={err}");
    let spec = dir.join("studio_app.rbst");
    assert!(spec.is_file(), "expected {}", spec.display());
    let content = fs::read_to_string(&spec).unwrap();
    assert!(content.contains("compose :studio_app"), "content={content}");

    let (code, scan_out, err) = run_r2r(&["domains", dir_s]);
    assert_eq!(code, 0, "r2r domains failed: stderr={err}");
    assert!(scan_out.contains("r2r-compose"), "scan_out={scan_out}");
    assert!(scan_out.contains("domain=compose"), "scan_out={scan_out}");
    assert!(scan_out.contains("engine=native"), "scan_out={scan_out}");
    assert!(!scan_out.contains("unknown"), "scan_out={scan_out}");

    // Supply matching parts for the starter template and verify native check passes.
    write_file(&dir, "cli.rbst", CLI_REAL);
    write_file(
        &dir,
        "core.rbst",
        r#"core "studio_core", version: "0.1.0" do
  step :ping, returns: :string, effects: [:pure] do
    param :msg, :string
  end
end
"#,
    );
    let (code, check_out, err) = run_r2r(&["check", spec.to_str().unwrap()]);
    assert_eq!(code, 0, "starter check failed: stdout={check_out} stderr={err}");
    assert!(check_out.contains("r2r-compose"), "check_out={check_out}");
}

#[test]
fn compose_five_real_world_topologies_check_and_inspect() {
    // Topology A: HTTP MCP + GPUI serve + entry + connect over: :mcp
    {
        let dir = temp_dir("topo-a");
        write_file(&dir, "daemon.rbst", MCP_DAEMON_7400);
        write_file(&dir, "desk.rbst", UI_DESK);
        let spec = write_file(
            &dir,
            "compose.rbst",
            r#"compose :studio_desk do
  part :daemon, dsl: :mcp
  part :desk, dsl: :ui, crate: :gpui

  output :binary do
    serve :daemon
    entry :desk
    connect :desk, to: :daemon, over: :mcp
  end
end
"#,
        );
        let spec_s = spec.to_str().unwrap();

        let (code, out, err) = run_r2r(&["check", spec_s]);
        assert_eq!(code, 0, "Topology A check failed: stdout={out} stderr={err}");
        assert!(out.contains("r2r-compose"), "out={out}");

        let (code, json_out, err) = run_r2r(&["inspect", spec_s, "--format", "json"]);
        assert_eq!(code, 0, "Topology A inspect failed: stderr={err}");
        let doc: serde_json::Value = serde_json::from_str(&json_out).expect("valid inspect json");
        assert_eq!(doc["compiler"], "r2r-compose");
        assert_eq!(doc["root_keyword"], "compose");
        let fp = doc["schema_fp"].as_str().expect("schema_fp");
        assert!(fp.starts_with("r2r1:"), "unexpected schema_fp={fp}");
    }

    // Topology B: Remote MCP via ../sibling/svc.rbst + GPUI + external LSP program
    {
        let dir = temp_dir("topo-b");
        write_file(&dir, "sibling/svc.rbst", MCP_DAEMON_7400);
        write_file(&dir, "app/editor.rbst", UI_DESK);
        let spec = write_file(
            &dir,
            "app/compose.rbst",
            r#"compose :editor_suite do
  part :svc, "../sibling/svc.rbst", dsl: :mcp
  part :editor, dsl: :ui, crate: :gpui
  part :language, external: true, command: "r2r lsp"

  output :binary do
    entry :editor
    connect :editor, to: :svc, over: :mcp
    connect :editor, to: :language, over: :lsp
  end
end
"#,
        );
        let (code, out, err) = run_r2r(&["check", spec.to_str().unwrap()]);
        assert_eq!(code, 0, "Topology B check failed: stdout={out} stderr={err}");
    }

    // Topology C: Remote MCP + TUI entry
    {
        let dir = temp_dir("topo-c");
        write_file(&dir, "sibling/ledger.rbst", MCP_DAEMON_7400);
        write_file(&dir, "app/monitor.rbst", TUI_COCKPIT);
        let spec = write_file(
            &dir,
            "app/compose.rbst",
            r#"compose :ledger_tui do
  part :ledger, "../sibling/ledger.rbst", dsl: :mcp
  part :monitor, dsl: :tui

  output :binary do
    entry :monitor
    connect :monitor, to: :ledger, over: :mcp
  end
end
"#,
        );
        let (code, out, err) = run_r2r(&["check", spec.to_str().unwrap()]);
        assert_eq!(code, 0, "Topology C check failed: stdout={out} stderr={err}");
    }

    // Topology D: Dual remote MCPs + TUI with conflict resolution (hide: true)
    {
        let dir = temp_dir("topo-d");
        write_file(&dir, "svc_a.rbst", MCP_SVC_A_7410);
        write_file(&dir, "svc_b.rbst", MCP_SVC_B_7411);
        write_file(&dir, "cockpit.rbst", TUI_COCKPIT);
        let spec = write_file(
            &dir,
            "compose.rbst",
            r#"compose :dual_cockpit do
  part :svc_a, dsl: :mcp
  part :svc_b, dsl: :mcp
  part :cockpit, dsl: :tui

  output :binary do
    entry :cockpit
    connect :cockpit, to: [:svc_a, :svc_b], over: :mcp do
      resolve :reload, from: :svc_a, hide: true
    end
  end
end
"#,
        );
        let (code, out, err) = run_r2r(&["check", spec.to_str().unwrap()]);
        assert_eq!(code, 0, "Topology D check failed: stdout={out} stderr={err}");
    }

    // Topology E: Two MCPs — one external remote, one served, connect :runner, to: :daemon
    {
        let dir = temp_dir("topo-e");
        write_file(&dir, "sibling/daemon.rbst", MCP_DAEMON_7400);
        write_file(&dir, "app/runner.rbst", MCP_SVC_B_7411);
        let spec = write_file(
            &dir,
            "app/compose.rbst",
            r#"compose :runner_bridge do
  part :daemon, "../sibling/daemon.rbst", dsl: :mcp
  part :runner, dsl: :mcp

  output :binary do
    serve :runner
    connect :runner, to: :daemon, over: :mcp
  end
end
"#,
        );
        let (code, out, err) = run_r2r(&["check", spec.to_str().unwrap()]);
        assert_eq!(code, 0, "Topology E check failed: stdout={out} stderr={err}");
    }
}

#[test]
fn compose_vendored_fixtures_smoke() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../test/fixtures");
    for rel in [
        "clap_dsl/test/fixtures/connect/app.rbst",
        "clap_dsl/test/fixtures/contract/app.rbst",
        "clap_dsl/test/fixtures/multi/app.rbst",
    ] {
        let p = root.join(rel);
        assert!(p.is_file(), "missing vendored fixture {}", p.display());
        let (code, out, err) = run_r2r(&["check", p.to_str().unwrap()]);
        assert_eq!(
            code, 0,
            "vendored fixture {} failed: stdout={out} stderr={err}",
            p.display()
        );
    }
}

#[test]
fn compose_k14_direct_emit_rustc_smoke_and_boundary_lock_conservation() {
    // Part 1: Native zero_core + cli delegation via NativePartProvider, manifest digests,
    // rustc -D warnings compile-smoke on emitted zero_core submodule, and boundary.lock conservation.
    let dir = temp_dir("k14-direct-native");
    write_file(&dir, "calc.rbst", ZERO_CORE_CALC);
    write_file(&dir, "cli.rbst", CLI_REAL);
    let compose_src = r#"compose :calc_direct do
  shape :pair do
    field :a, :i64
    field :b, :i64
  end

  part :calc, dsl: :zero_core
  part :cli, dsl: :cli

  output :binary do
    entry :cli
    connect :cli, to: :calc, over: :direct do
      operation :add, takes: :pair, gives: :i64, effects: [:pure]
    end
  end
end
"#;
    let spec = write_file(&dir, "compose.rbst", compose_src);
    let spec_s = spec.to_str().unwrap();
    let out_dir = dir.join("out");
    let out_s = out_dir.to_str().unwrap();

    let (code, out, err) = run_r2r(&["build", spec_s, "--emit-only", "-o", out_s]);
    assert_eq!(code, 0, "build --emit-only failed: stdout={out} stderr={err}");

    for rel in [
        "Cargo.toml",
        "src/main.rs",
        "src/calc.rs",
        "src/cli.rs",
        "src/calc_direct.rs",
        "boundary.lock",
        "r2r-manifest.json",
    ] {
        assert!(
            out_dir.join(rel).is_file(),
            "expected emitted artifact {rel} under {}",
            out_dir.display()
        );
    }

    // Verify r2r-manifest.json compiler and deterministic SHA-256/384 digests.
    let manifest_raw = fs::read_to_string(out_dir.join("r2r-manifest.json")).unwrap();
    let manifest: serde_json::Value = serde_json::from_str(&manifest_raw).expect("valid manifest");
    assert_eq!(manifest["compiler"], "r2r-compose");
    let artifacts = manifest["artifacts"].as_array().expect("artifacts array");
    assert!(!artifacts.is_empty());
    for art in artifacts {
        let s256 = art["digests"]["sha256"].as_str().expect("sha256");
        let s384 = art["digests"]["sha384"].as_str().expect("sha384");
        assert!(is_hex(s256, 64), "invalid sha256: {s256}");
        assert!(is_hex(s384, 96), "invalid sha384: {s384}");
    }
    let (code, _vout, err) = run_r2r(&["verify", out_s]);
    assert_eq!(code, 0, "r2r verify failed: stderr={err}");

    // Verify NativePartProvider compiled real r2r-zero-dsl & r2r-clap parts and stripped crate attrs.
    let cargo_toml = fs::read_to_string(out_dir.join("Cargo.toml")).unwrap();
    assert!(cargo_toml.contains("clap ="), "Cargo.toml missing clap dep:\n{cargo_toml}");
    assert!(cargo_toml.contains("serde ="), "Cargo.toml missing serde dep:\n{cargo_toml}");

    let calc_rs = fs::read_to_string(out_dir.join("src/calc.rs")).unwrap();
    assert!(calc_rs.contains("pub fn add(a: i64, b: i64) -> i64"), "calc.rs={calc_rs}");
    assert!(!calc_rs.contains("\n#![no_std]"), "unstripped #![no_std] in calc.rs");
    assert!(!calc_rs.contains("\n#![forbid(unsafe_code)]"), "unstripped #![forbid] in calc.rs");

    // Live rustc -D warnings compile-smoke on the emitted zero_core submodule.
    let rlib_out = dir.join("libcalc_mod.rlib");
    let rustc_lib = Command::new("rustc")
        .args([
            "--edition",
            "2021",
            "-D",
            "warnings",
            "--crate-type",
            "lib",
            "-o",
            rlib_out.to_str().unwrap(),
            out_dir.join("src/calc.rs").to_str().unwrap(),
        ])
        .output()
        .expect("spawn rustc on src/calc.rs");
    assert!(
        rustc_lib.status.success(),
        "rustc -D warnings failed on emitted src/calc.rs:\n{}",
        String::from_utf8_lossy(&rustc_lib.stderr)
    );

    // Copy boundary.lock beside compose.rbst and prove conservation!
    let lock_json = fs::read_to_string(out_dir.join("boundary.lock")).unwrap();
    write_file(&dir, "boundary.lock", &lock_json);

    // 1. Interior body edit preserving boundary signature & effects MUST PASS.
    write_file(
        &dir,
        "calc.rbst",
        r#"core "calc_core", version: "0.1.0" do
  set :profile, :no_std_core
  set :rust, :none

  fn :add, returns: :i64 do
    param :a, :i64
    param :b, :i64
    body do |a, b|
      # Refactored interior implementation; boundary add(a: i64, b: i64) -> i64 [:pure] conserved.
      (a + b) + 0
    end
  end
end
"#,
    );
    let (code, out, err) = run_r2r(&["check", spec_s]);
    assert_eq!(
        code, 0,
        "interior edit must pass boundary.lock: stdout={out} stderr={err}"
    );

    // 2. Boundary mutation (widened effect [:pure] -> [:io]) MUST FAIL with E-COMPOSE-BOUNDARY-DRIFT.
    write_file(
        &dir,
        "calc.rbst",
        r#"core "calc_core", version: "0.1.0" do
  step :add, returns: :i64, effects: [:io] do
    param :a, :i64
    param :b, :i64
  end
end
"#,
    );
    let widened = compose_src.replace("effects: [:pure]", "effects: [:io]");
    write_file(&dir, "compose.rbst", &widened);
    let (code, out, err) = run_r2r(&["check", spec_s]);
    assert_ne!(code, 0, "widened boundary must fail check");
    assert!(
        err.contains("E-COMPOSE-BOUNDARY-DRIFT") || out.contains("E-COMPOSE-BOUNDARY-DRIFT"),
        "expected E-COMPOSE-BOUNDARY-DRIFT, got stdout={out} stderr={err}"
    );

    // 3. Boundary mutation (removed op via hide: true) MUST FAIL with E-COMPOSE-BOUNDARY-DRIFT.
    write_file(&dir, "calc.rbst", ZERO_CORE_CALC);
    let removed = r#"compose :calc_direct do
  shape :pair do
    field :a, :i64
    field :b, :i64
  end

  part :calc, dsl: :zero_core
  part :cli, dsl: :cli

  output :binary do
    entry :cli
    connect :cli, to: :calc, over: :direct do
      resolve :add, from: :calc, hide: true
    end
  end
end
"#;
    write_file(&dir, "compose.rbst", removed);
    let (code, out, err) = run_r2r(&["check", spec_s]);
    assert_ne!(code, 0, "removed boundary op must fail check");
    assert!(
        err.contains("E-COMPOSE-BOUNDARY-DRIFT") || out.contains("E-COMPOSE-BOUNDARY-DRIFT"),
        "expected E-COMPOSE-BOUNDARY-DRIFT, got stdout={out} stderr={err}"
    );

    // Part 2: 2-part single-entry binary with REAL r2r-zero-dsl calc part + REAL r2r-clap cli part,
    // then live rustc -D warnings binary smoke executing InProcessCalcCap::add(20, 22) == 42!
    let dir2 = temp_dir("k14-direct-bin-smoke");
    write_file(&dir2, "calc.rbst", ZERO_CORE_CALC);
    write_file(&dir2, "cli.rbst", CLI_REAL);
    let spec2 = write_file(
        &dir2,
        "compose.rbst",
        r#"compose :calc_bin_smoke do
  part :calc, dsl: :zero_core
  part :cli, dsl: :cli

  output :binary do
    entry :cli
    connect :cli, to: :calc, over: :direct do
      operation :add, gives: :i64, effects: [:pure]
    end
  end
end
"#,
    );
    let out2 = dir2.join("out");
    let (code, out, err) = run_r2r(&[
        "build",
        spec2.to_str().unwrap(),
        "--emit-only",
        "-o",
        out2.to_str().unwrap(),
    ]);
    assert_eq!(code, 0, "build --emit-only (bin smoke) failed: stdout={out} stderr={err}");

    let calc_rs2 = fs::read_to_string(out2.join("src/calc.rs")).expect("read real src/calc.rs");
    assert!(calc_rs2.contains("pub fn add("), "expected real r2r-zero-dsl calc.rs, got:\n{calc_rs2}");
    assert!(!calc_rs2.contains("Stub module"), "expected real r2r-zero-dsl calc.rs, not stub");
    let direct_rs2 = fs::read_to_string(out2.join("src/calc_direct.rs")).expect("read src/calc_direct.rs");
    assert!(direct_rs2.contains("Ok(crate::calc::add("), "expected Ok(...) wrapper for zero_core direct call:\n{direct_rs2}");

    // Live rustc -D warnings binary smoke on the unmodified src/main.rs + src/calc.rs + src/calc_direct.rs
    // (with a zero-dep cli harness since bare rustc has no --extern clap) verifying InProcessCalcCap::add(20, 22) == 42.
    fs::write(
        out2.join("src/cli.rs"),
        r#"pub fn run() -> std::process::ExitCode {
    use crate::calc_direct::{CalcCap, InProcessCalcCap};
    let cap = InProcessCalcCap::new();
    assert_eq!(cap.add(20, 22).expect("direct add ok"), 42);
    std::process::ExitCode::SUCCESS
}
"#,
    )
    .expect("write zero-dep cli smoke harness");

    let bin_path = dir2.join("calc_bin_smoke");
    let rustc_bin = Command::new("rustc")
        .args([
            "--edition",
            "2021",
            "-D",
            "warnings",
            "--crate-type",
            "bin",
            "-o",
            bin_path.to_str().unwrap(),
            out2.join("src/main.rs").to_str().unwrap(),
        ])
        .output()
        .expect("spawn rustc on emitted src/main.rs");
    assert!(
        rustc_bin.status.success(),
        "rustc -D warnings failed on composed src/main.rs:\n{}",
        String::from_utf8_lossy(&rustc_bin.stderr)
    );

    let run_bin = Command::new(&bin_path)
        .output()
        .expect("execute compiled composed binary");
    assert!(
        run_bin.status.success(),
        "compiled composed binary exited non-zero: {}",
        String::from_utf8_lossy(&run_bin.stderr)
    );
}

#[test]
fn compose_negative_invalid_compositions_emit_exact_codes() {
    let dir = temp_dir("negatives");
    write_file(
        &dir,
        "a.rbst",
        r#"cli "a" do
  command :op_a do
  end
end
"#,
    );
    write_file(
        &dir,
        "b.rbst",
        r#"cli "b" do
  command :op_b do
  end
end
"#,
    );
    write_file(&dir, "cli.rbst", CLI_REAL);
    write_file(&dir, "calc.rbst", ZERO_CORE_CALC);
    write_file(&dir, "desk.rbst", UI_DESK);
    write_file(
        &dir,
        "io_core.rbst",
        r#"core "io_core", version: "0.1.0" do
  step :fetch, returns: :string, effects: [:io, :net] do
    param :url, :string
  end
end
"#,
    );
    write_file(
        &dir,
        "p1.rbst",
        r#"mcp "p1", version: "0.1.0" do
  setting :port, env: "P1_PORT", type: :i64, default: 7450
  params :PingParams do
    field :msg, :string
  end
  tool :ping, params: :PingParams do
  end
end
"#,
    );
    write_file(
        &dir,
        "p2.rbst",
        r#"mcp "p2", version: "0.1.0" do
  setting :port, env: "P2_PORT", type: :i64, default: 7450
  params :PingParams do
    field :msg, :string
  end
  tool :ping, params: :PingParams do
  end
end
"#,
    );
    write_file(&dir, "svc_a.rbst", MCP_SVC_A_7410);
    write_file(&dir, "svc_b.rbst", MCP_SVC_B_7411);

    let cases: &[(&str, &str, &str)] = &[
        (
            "cycle.rbst",
            r#"compose :cyc do
  part :a, dsl: :cli
  part :b, dsl: :cli
  output :binary do
    entry :a
    connect :a, to: :b, over: :direct
    connect :b, to: :a, over: :direct
  end
end
"#,
            "E-COMPOSE-DIRECT-CYCLE",
        ),
        (
            "effect_ceiling.rbst",
            r#"compose :bad_eff do
  shape :url_req do
    field :url, :string
  end
  part :io_core, dsl: :zero_core
  part :cli, dsl: :cli
  output :binary do
    entry :cli
    connect :cli, to: :io_core, over: :direct do
      operation :fetch, takes: :url_req, gives: :string, effects: [:pure]
    end
  end
end
"#,
            "E-CAP-EFFECT",
        ),
        (
            "shape_mismatch.rbst",
            r#"compose :bad_shape do
  shape :pair do
    field :a, :i64
    field :b, :i64
  end
  part :calc, dsl: :zero_core
  part :cli, dsl: :cli
  output :binary do
    entry :cli
    connect :cli, to: :calc, over: :direct do
      operation :add, takes: :pair, gives: :string, effects: [:pure]
    end
  end
end
"#,
            "E-CAP-SHAPE",
        ),
        (
            "port_clash.rbst",
            r#"compose :clash do
  part :p1, dsl: :mcp
  part :p2, dsl: :mcp
  output :binary do
    serve :p1, :p2
  end
end
"#,
            "E-COMPOSE-PORT-CLASH",
        ),
        (
            "op_shared.rbst",
            r#"compose :shared do
  part :svc_a, dsl: :mcp
  part :svc_b, dsl: :mcp
  part :a, dsl: :cli
  output :binary do
    serve :svc_a, :svc_b
    entry :a
    connect :a, to: [:svc_a, :svc_b], over: :mcp
  end
end
"#,
            "E-COMPOSE-OPERATION-SHARED",
        ),
        (
            "ui_needs_crate.rbst",
            r#"compose :bad_ui do
  part :desk, dsl: :ui
  output :binary do
    entry :desk
  end
end
"#,
            "E-COMPOSE-PART-NEEDS-CRATE",
        ),
        (
            "part_main_reserved.rbst",
            r#"compose :bad_main do
  part :main, dsl: :cli
  output :binary do
    entry :main
  end
end
"#,
            "E-COMPOSE-PART-NAME-MAIN",
        ),
        (
            "opt_to_req_shape.rbst",
            r#"compose :opt_req do
  shape :loose_pair do
    field :a, :i64, optional: true
    field :b, :i64
  end
  part :calc, dsl: :zero_core
  part :cli, dsl: :cli
  output :binary do
    entry :cli
    connect :cli, to: :calc, over: :direct do
      operation :add, takes: :loose_pair, gives: :i64, effects: [:pure]
    end
  end
end
"#,
            "E-CAP-SHAPE",
        ),
    ];

    for (file, src, expected_code) in cases {
        let p = write_file(&dir, file, src);
        let (code, out, err) = run_r2r(&["check", p.to_str().unwrap()]);
        assert_ne!(
            code, 0,
            "expected non-zero exit for {file} ({expected_code}), got stdout={out}"
        );
        let combined = format!("{out}\n{err}");
        assert!(
            combined.contains(expected_code),
            "expected {expected_code} for {file}, got:\n{combined}"
        );
    }

    // Malformed effects: in provider part must fail closed (never silently downgrade to :pure)
    write_file(
        &dir,
        "bad_eff.rbst",
        r#"core "bad_eff", version: "0.1.0" do
  step :boom, returns: :i64, effects: [:unknown_effect] do
    param :x, :i64
  end
end
"#,
    );
    let bad_eff_spec = write_file(
        &dir,
        "bad_eff_compose.rbst",
        r#"compose :bad_eff_app do
  part :bad_eff, dsl: :zero_core
  part :cli, dsl: :cli
  output :binary do
    entry :cli
    connect :cli, to: :bad_eff, over: :direct do
      operation :boom, gives: :i64, effects: [:pure]
    end
  end
end
"#,
    );
    let (code, stdout, stderr) = run_r2r(&["check", bad_eff_spec.to_str().unwrap()]);
    assert_ne!(code, 0, "expected malformed effects to fail closed, got stdout={stdout} stderr={stderr}");
    assert!(
        stderr.contains("E-COMPOSE-OPERATION-USAGE") || stdout.contains("E-COMPOSE-OPERATION-USAGE"),
        "expected E-COMPOSE-OPERATION-USAGE for malformed effects, got stdout={stdout} stderr={stderr}"
    );
}

#[test]
fn compose_native_part_provider_fails_closed_on_invalid_domain_parts() {
    // 1. Broken MCP part (unknown auth_setting) MUST propagate real r2r-rmcp CompileError.
    {
        let dir = temp_dir("fail-closed-mcp");
        write_file(
            &dir,
            "srv.rbst",
            r#"mcp "bad_srv", version: "0.1.0" do
  transport :http, port: 7430, auth_setting: :missing_token
  tool :status do
    body do
      "ok"
    end
  end
end
"#,
        );
        let spec = write_file(
            &dir,
            "compose.rbst",
            r#"compose :bad_mcp_app do
  part :srv, dsl: :mcp
  part :cli, dsl: :cli
  output :binary do
    serve :srv
    connect :cli, to: :srv, over: :mcp
    entry :cli
  end
end
"#,
        );
        let out_dir = dir.join("out");
        let (code, out, err) = run_r2r(&[
            "build",
            spec.to_str().unwrap(),
            "--emit-only",
            "-o",
            out_dir.to_str().unwrap(),
        ]);
        assert_ne!(code, 0, "broken MCP part must fail closed, got stdout={out}");
        let combined = format!("{out}\n{err}");
        assert!(
            combined.contains("missing_token") || combined.contains("auth_setting"),
            "expected real r2r-rmcp diagnostic for unknown auth_setting, got:\n{combined}"
        );
    }

    // 2. Broken zero_core part (invalid statement) MUST propagate real r2r-zero-dsl CompileError.
    {
        let dir = temp_dir("fail-closed-zero");
        write_file(
            &dir,
            "calc.rbst",
            r#"core "bad_core", version: "0.1.0" do
  bogus_keyword :nope
end
"#,
        );
        write_file(&dir, "cli.rbst", CLI_REAL);
        let spec = write_file(
            &dir,
            "compose.rbst",
            r#"compose :bad_zero_app do
  part :calc, dsl: :zero_core
  part :cli, dsl: :cli
  output :binary do
    entry :cli
    connect :cli, to: :calc, over: :direct
  end
end
"#,
        );
        let out_dir = dir.join("out");
        let (code, out, err) = run_r2r(&[
            "build",
            spec.to_str().unwrap(),
            "--emit-only",
            "-o",
            out_dir.to_str().unwrap(),
        ]);
        assert_ne!(code, 0, "broken zero_core part must fail closed, got stdout={out}");
        let combined = format!("{out}\n{err}");
        assert!(
            combined.contains("bogus_keyword") || combined.contains("E-"),
            "expected real r2r-zero-dsl diagnostic, got:\n{combined}"
        );
    }

    // 3. Broken cli part (missing run block) MUST propagate E-CLI-COMMAND-RUN-COUNT.
    {
        let dir = temp_dir("fail-closed-cli");
        write_file(
            &dir,
            "cli.rbst",
            r#"cli "broken_cli", version: "0.1.0" do
  command :status do
  end
end
"#,
        );
        let spec = write_file(
            &dir,
            "compose.rbst",
            r#"compose :bad_cli_app do
  part :cli, dsl: :cli
  output :binary do
    entry :cli
  end
end
"#,
        );
        let out_dir = dir.join("out");
        let (code, out, err) = run_r2r(&[
            "build",
            spec.to_str().unwrap(),
            "--emit-only",
            "-o",
            out_dir.to_str().unwrap(),
        ]);
        assert_ne!(code, 0, "broken cli part must fail closed, got stdout={out}");
        let combined = format!("{out}\n{err}");
        assert!(
            combined.contains("E-CLI-COMMAND-RUN-COUNT"),
            "expected E-CLI-COMMAND-RUN-COUNT, got:\n{combined}"
        );
    }
}

#[test]
fn compose_mcp_plus_synthesized_cli_real_rmcp_client_and_module_hygiene() {
    let dir = temp_dir("mcp-synth-cli-real");
    write_file(
        &dir,
        "rust/helper.rs",
        r#"#![allow(dead_code)]
use crate::types::PingParams;

pub fn describe(p: &PingParams) -> String {
    p.msg.clone()
}
"#,
    );
    write_file(
        &dir,
        "srv.rbst",
        r#"mcp "echo_srv", version: "0.1.0" do
  transport :http, port: 7420
  rust_file "rust/helper.rs", as: :helper
  rust_item "fn local_check(p: &crate::types::PingParams) -> &str { &p.msg }"

  params :PingParams do
    field :msg, :string
  end

  tool :ping, params: :PingParams do
    body do |msg|
      "pong: #{msg}"
    end
  end

  tool :status do
    body do
      "ready"
    end
  end
end
"#,
    );
    let spec = write_file(
        &dir,
        "compose.rbst",
        r#"compose "echo-tool" do
  part :srv, dsl: :mcp
  part :cli, dsl: :cli

  output :binary do
    serve :srv
    connect :cli, to: :srv, over: :mcp
    entry :cli
  end
end
"#,
    );

    let out_dir = dir.join("out");
    let out_s = out_dir.to_str().unwrap();
    let (code, out, err) = run_r2r(&["build", spec.to_str().unwrap(), "--emit-only", "-o", out_s]);
    assert_eq!(code, 0, "mcp + synthesized cli build failed: stdout={out} stderr={err}");

    for rel in [
        "Cargo.toml",
        "src/main.rs",
        "src/srv.rs",
        "src/srv/types.rs",
        "src/srv/schema.rs",
        "src/srv/helper.rs",
        "src/srv/client.rs",
        "src/cli.rs",
        "boundary.lock",
        "r2r-manifest.json",
    ] {
        assert!(
            out_dir.join(rel).is_file(),
            "missing emitted artifact {rel} under {}",
            out_dir.display()
        );
    }

    // Verify r2r-rmcp part_files hygiene: no fn main(), no #![...], crate::types -> self::types in src/srv.rs
    let srv_rs = fs::read_to_string(out_dir.join("src/srv.rs")).unwrap();
    assert!(!srv_rs.contains("fn main("), "src/srv.rs must not contain fn main():\n{srv_rs}");
    assert!(!srv_rs.contains("#!["), "src/srv.rs must strip inner crate attrs:\n{srv_rs}");
    assert!(srv_rs.contains("pub async fn run()"), "src/srv.rs missing pub async fn run()");
    assert!(
        srv_rs.contains("self::types::PingParams"),
        "src/srv.rs must rewrite crate::types -> self::types:\n{srv_rs}"
    );
    assert!(!srv_rs.contains("crate::types"), "src/srv.rs still contains crate::types");

    // Verify sibling file rewriting: no #![...] and crate::types -> super::types in src/srv/helper.rs
    let helper_rs = fs::read_to_string(out_dir.join("src/srv/helper.rs")).unwrap();
    assert!(!helper_rs.contains("#!["), "src/srv/helper.rs must strip inner crate attrs");
    assert!(
        helper_rs.contains("use super::types::PingParams;"),
        "src/srv/helper.rs must rewrite crate::types -> super::types:\n{helper_rs}"
    );

    // Verify REAL r2r-rmcp StreamableHttpClient in src/srv/client.rs
    let client_rs = fs::read_to_string(out_dir.join("src/srv/client.rs")).unwrap();
    assert!(client_rs.contains("StreamableHttpClient"), "expected real rmcp client:\n{client_rs}");
    assert!(client_rs.contains("pub fn set_addr("), "missing set_addr in client.rs");
    assert!(client_rs.contains("\"SRV_ADDR\""), "missing SRV_ADDR in client.rs");
    assert!(
        client_rs.contains("pub async fn ping(msg: String) -> Result<String, String>"),
        "missing typed async ping fn in client.rs:\n{client_rs}"
    );
    assert!(
        client_rs.contains("pub async fn status() -> Result<String, String>"),
        "missing typed async status fn in client.rs:\n{client_rs}"
    );

    // Verify Cargo.toml merged rmcp server + client features and hyper/sse-stream deps
    let cargo_toml = fs::read_to_string(out_dir.join("Cargo.toml")).unwrap();
    assert!(cargo_toml.contains("rmcp = { version = \"=3.10.0\""), "Cargo.toml={cargo_toml}");
    assert!(cargo_toml.contains("\"transport-streamable-http-client\""), "Cargo.toml={cargo_toml}");
    assert!(cargo_toml.contains("\"transport-streamable-http-server\""), "Cargo.toml={cargo_toml}");
    assert!(cargo_toml.contains("hyper ="), "Cargo.toml missing hyper:\n{cargo_toml}");
    assert!(cargo_toml.contains("sse-stream = \"0.2.4\""), "Cargo.toml missing sse-stream:\n{cargo_toml}");

    // Verify synthesized CLI and main.rs wiring
    let cli_rs = fs::read_to_string(out_dir.join("src/cli.rs")).unwrap();
    assert!(cli_rs.contains("pub fn run_from(args: &[String]) -> std::process::ExitCode"));
    assert!(cli_rs.contains("--srv-addr"), "cli.rs missing --srv-addr");
    assert!(cli_rs.contains("crate::srv_client::set_addr("));
    assert!(cli_rs.contains("crate::srv_client::ping(val_msg)"));
    assert!(cli_rs.contains("crate::srv_client::status()"));
    assert!(cli_rs.contains("--help"));

    let main_rs = fs::read_to_string(out_dir.join("src/main.rs")).unwrap();
    assert!(main_rs.contains("mod srv;"));
    assert!(main_rs.contains("mod cli;"));
    assert!(main_rs.contains("#[path = \"srv/client.rs\"]\nmod srv_client;"));
    assert!(main_rs.contains("dispatch_serve(target, &args)"));
    assert!(main_rs.contains("cli::run_from(&args)"));

    let (vcode, _vout, verr) = run_r2r(&["verify", out_s]);
    assert_eq!(vcode, 0, "r2r verify failed on mcp + synthesized cli output: stderr={verr}");
}

#[test]
fn compose_tui_with_connected_mcp_resolve_hide_and_sibling_check() {
    let dir = temp_dir("tui-connected-mcp");
    let backend_src = r#"mcp "backend_srv", version: "0.1.0" do
  setting :port, env: "BACKEND_PORT", type: :i64, default: 7400
  params :PingParams do
    field :msg, :string
  end
  params :NoParams do
  end
  tool :ping, params: :PingParams do
    body do |msg|
      "pong: #{msg}"
    end
  end
  tool :reload, params: :NoParams do
    body do
      "backend reloaded"
    end
  end
  transport :http, port: setting(:port)
end
"#;
    let worker_src = r#"mcp "worker_srv", version: "0.1.0" do
  setting :port, env: "WORKER_PORT", type: :i64, default: 7401
  params :NoParams do
  end
  tool :reload, params: :NoParams do
    body do
      "worker reloaded"
    end
  end
  transport :http, port: setting(:port)
end
"#;
    let tui_src = r#"tui "app", backend: :crossterm do
  state do
    field :banner, :string, default: "ready"
  end

  action :do_ping do
    Backend.ping("hi", then: :on_reply, fail: :on_err)
    Worker.reload(then: :on_reply, fail: :on_err)
  end

  action :on_reply, raw: :string do
    @banner = raw
  end

  action :on_err, err: :string do
    @banner = err
  end

  view :Main do
    text @banner
  end

  root :Main
end
"#;
    let compose_src = r#"compose :dash_tui do
  part :backend, dsl: :mcp
  part :worker, dsl: :mcp
  part :app, dsl: :tui
  output :binary do
    entry :app
    connect :app, to: [:backend, :worker], over: :mcp do
      resolve :reload, from: :backend, hide: true
    end
  end
end
"#;

    write_file(&dir, "backend.rbst", backend_src);
    write_file(&dir, "worker.rbst", worker_src);
    let app_path = write_file(&dir, "app.rbst", tui_src);
    let compose_path = write_file(&dir, "compose.rbst", compose_src);
    let out_dir = dir.join("out");

    // 1. Standalone `r2r check app.rbst` discovers sibling compose.rbst MCP connections.
    let (ccode, cout, cerr) = run_r2r(&["check", app_path.to_str().unwrap()]);
    assert_eq!(
        ccode, 0,
        "standalone r2r check app.rbst failed with sibling compose.rbst: stdout={cout} stderr={cerr}"
    );
    assert!(cout.contains("r2r-ratatui"), "unexpected check stdout: {cout}");

    // 2. `r2r build --emit-only compose.rbst` wires real MCP clients + composed TUI part.
    let (bcode, bout, berr) = run_r2r(&[
        "build",
        "--emit-only",
        compose_path.to_str().unwrap(),
        "-o",
        out_dir.to_str().unwrap(),
    ]);
    assert_eq!(bcode, 0, "compose build failed: stdout={bout} stderr={berr}");

    let app_rs = fs::read_to_string(out_dir.join("src/app.rs")).unwrap();
    assert!(
        app_rs.contains("crate::backend_client::ping("),
        "missing backend_client::ping in src/app.rs:\n{app_rs}"
    );
    assert!(
        app_rs.contains("crate::worker_client::reload("),
        "missing worker_client::reload in src/app.rs:\n{app_rs}"
    );
    assert!(app_rs.contains("--backend-addr"), "missing --backend-addr in src/app.rs");
    assert!(app_rs.contains("--worker-addr"), "missing --worker-addr in src/app.rs");
    assert!(app_rs.contains("pub fn run() -> std::process::ExitCode"));

    let main_rs = fs::read_to_string(out_dir.join("src/main.rs")).unwrap();
    assert!(main_rs.contains("mod app;"));
    assert!(main_rs.contains("#[path = \"backend/client.rs\"]\nmod backend_client;"));
    assert!(main_rs.contains("#[path = \"worker/client.rs\"]\nmod worker_client;"));
    assert!(main_rs.contains("app::run()"));

    let cargo_toml = fs::read_to_string(out_dir.join("Cargo.toml")).unwrap();
    assert!(cargo_toml.contains("ratatui-core ="), "Cargo.toml={cargo_toml}");
    assert!(cargo_toml.contains("rmcp ="), "Cargo.toml={cargo_toml}");
    assert!(cargo_toml.contains("tokio ="), "Cargo.toml={cargo_toml}");

    let (vcode, _vout, verr) = run_r2r(&["verify", out_dir.to_str().unwrap()]);
    assert_eq!(vcode, 0, "r2r verify failed on composed tui output: stderr={verr}");

    // 3. Calling the hidden Backend.reload op must fail standalone check cleanly.
    let bad_tui_src = tui_src.replace("Worker.reload(", "Backend.reload(");
    write_file(&dir, "app.rbst", &bad_tui_src);
    let (bad_code, _bad_out, bad_err) = run_r2r(&["check", app_path.to_str().unwrap()]);
    assert_ne!(bad_code, 0, "hidden Backend.reload should fail r2r check");
    assert!(
        bad_err.contains("reload") || bad_err.contains("Backend"),
        "expected error mentioning hidden Backend.reload, got: {bad_err}"
    );
}

