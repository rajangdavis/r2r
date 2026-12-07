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
        .join("r2r-cli-web-tests")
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
fn web_new_check_inspect_build_sandbox_and_verify_receipt_html() {
    let dir = temp_dir("web-e2e");
    let dir_s = dir.to_str().unwrap();

    // 1. Scaffold starter web app natively
    let (code, out, err) = run_r2r(&["new", "web", "demo_web", "-o", dir_s]);
    assert_eq!(code, 0, "new web failed: stderr={err}");
    let app_path = dir.join("demo_web.rbst");
    assert!(app_path.is_file(), "expected {}", app_path.display());
    assert!(out.contains("demo_web.rbst"), "out={out}");
    let app_s = app_path.to_str().unwrap();

    // 2. Native check (pure, no Ruby fallback)
    let (code, out, err) = run_r2r(&["check", app_s, "--pure"]);
    assert_eq!(code, 0, "check web failed: stderr={err}");
    assert!(out.contains("r2r-axum"), "out={out}");
    assert!(out.contains("fp=r2r1:"), "out={out}");

    // 3. Native inspect --format json
    let (code, out, err) = run_r2r(&["inspect", app_s, "--format", "json"]);
    assert_eq!(code, 0, "inspect web failed: stderr={err}");
    let refl: serde_json::Value = serde_json::from_str(&out).expect("valid inspect json");
    assert_eq!(refl["compiler"], "r2r-axum");
    assert_eq!(refl["domain"], "web");
    assert_eq!(refl["root_keyword"], "application");
    assert_eq!(refl["unit_name"], "demo_web");
    assert!(refl["schema_fp"].as_str().unwrap().starts_with("r2r1:"));

    // 4. Build --emit-only --sandbox
    let out_dir = dir.join("emitted");
    let out_s = out_dir.to_str().unwrap();
    let (code, out, err) = run_r2r(&["build", app_s, "-o", out_s, "--emit-only", "--sandbox"]);
    assert_eq!(code, 0, "build web failed: stderr={err}");
    assert!(out.contains("emitted"), "out={out}");
    for expected in [
        "Cargo.toml",
        "src/main.rs",
        "src/routes.rs",
        "src/listener.rs",
        "r2r-manifest.json",
    ] {
        assert!(
            out_dir.join(expected).is_file(),
            "missing emitted file {expected}"
        );
    }
    assert!(
        out_dir.join("sandbox").is_dir(),
        "expected sandbox profiles directory"
    );

    // 5. Verify --receipt and --receipt --html
    let (code, receipt, err) = run_r2r(&["verify", out_s, "--receipt"]);
    assert_eq!(code, 0, "verify --receipt failed: stderr={err}");
    assert!(receipt.contains("r2r-axum"), "receipt={receipt}");

    let (code, html, err) = run_r2r(&["verify", out_s, "--receipt", "--html"]);
    assert_eq!(code, 0, "verify --receipt --html failed: stderr={err}");
    assert!(
        html.contains("<!DOCTYPE html>") || html.contains("<!doctype html>"),
        "html={html}"
    );
    assert!(html.contains("sha384:"), "HTML receipt must display sha384 multi-digests");
}

#[test]
fn web_composed_fips_pqc_full_stack_check_and_build() {
    let dir = temp_dir("web-fips-pqc");
    let app_path = dir.join("fortress_web.rbst");
    let src = r##"application "fortress_web", version: "1.0.0" do
  set :rust, :none
  set :fips, :strict
  set :pqc, :strict
  set :force_ssl, true
  set :port, 8443
  set :layout, :main
  set :jobs_backend, :sqlite

  tls :rustls_fips_pqc_hybrid, cert_env: "APP_CERT", key_env: "APP_KEY"
  use_layer :rack_defaults, security_headers: true
  use_layer :timeout, secs: 15

  database :sqlite, path: "fortress.db", env: "DATABASE_PATH"
  migrations "db/migrate"
  record :Item do
    field :id, :i64
    field :title, :string
  end
  query :list_items, args: { limit: :i64 }, returns: list(:Item), sql: "SELECT id, title FROM items LIMIT :limit"

  layout :main, template: "<html><title>{{ title }}</title><body>{{ yield }}</body></html>"
  view :index, locals: [:title, :heading], template: "<h1>{{ heading }}</h1>"

  job :NotifyWorker, queue: :critical, retries: 5 do
    arg :item_id, :i64
  end
  mailer :AlertMailer, from: "alerts@fortress.example" do
    mail :created, subject: "Item Created" do
      arg :email, :string
    end
  end

  get "/", effects: [:async, :net, :crypto, :db_read] do
    list_items(limit: 10)
  end
end
"##;
    fs::write(&app_path, src).expect("write fortress_web.rbst");
    let app_s = app_path.to_str().unwrap();

    // Check with --fips --pqc --pure
    let (code, out, err) = run_r2r(&["check", app_s, "--fips", "--pqc", "--pure"]);
    assert_eq!(code, 0, "check --fips --pqc failed: stderr={err}");
    assert!(out.contains("r2r-axum"), "out={out}");

    // Build with --fips --pqc --pure --emit-only
    let out_dir = dir.join("fortress-out");
    let out_s = out_dir.to_str().unwrap();
    let (code, _out, err) = run_r2r(&[
        "build",
        app_s,
        "-o",
        out_s,
        "--fips",
        "--pqc",
        "--pure",
        "--emit-only",
    ]);
    assert_eq!(code, 0, "build --fips --pqc failed: stderr={err}");
    for expected in [
        "Cargo.toml",
        "src/main.rs",
        "src/routes.rs",
        "src/listener.rs",
        "src/tls.rs",
        "src/layers.rs",
        "src/db.rs",
        "src/views.rs",
        "src/jobs.rs",
        "r2r-manifest.json",
    ] {
        assert!(
            out_dir.join(expected).is_file(),
            "missing composed emitted file {expected}"
        );
    }

    let manifest_raw = fs::read_to_string(out_dir.join("r2r-manifest.json")).unwrap();
    let manifest: serde_json::Value = serde_json::from_str(&manifest_raw).unwrap();
    assert_eq!(manifest["compiler"], "r2r-axum");
    assert_eq!(manifest["policy"]["fips_strict"], true);
    assert_eq!(manifest["policy"]["pqc_strict"], true);

    let tls_rs = fs::read_to_string(out_dir.join("src/tls.rs")).unwrap();
    assert!(tls_rs.contains("MLKEM1024"), "expected MLKEM1024 in src/tls.rs");

    let (code, _out, err) = run_r2r(&["verify", out_s]);
    assert_eq!(code, 0, "verify fortress build failed: stderr={err}");
}

#[test]
fn standalone_web_sibling_domains_check_inspect_build_and_scan() {
    let dir = temp_dir("web-siblings");

    let specs: &[(&str, &str, &str, &str, &str)] = &[
        (
            "edge_http.rbst",
            "r2r-hyper",
            "web",
            "src/listener.rs",
            r##"http "edge_api", version: "0.1.0" do
  set :bind, "127.0.0.1"
  set :port, 9090
  set :rust, :none
end
"##,
        ),
        (
            "web_stack.rbst",
            "r2r-tower",
            "web",
            "src/layers.rs",
            r##"middleware "web_stack", version: "0.1.0" do
  set :rust, :none
  use_layer :trace
  use_layer :timeout, secs: 30
  use_layer :csrf
end
"##,
        ),
        (
            "notes_sql.rbst",
            "r2r-sql",
            "web",
            "src/db.rs",
            r##"sql "notes_db", version: "0.1.0" do
  set :rust, :none
  database :sqlite, path: "notes.sqlite3", env: "DATABASE_PATH"
  record :Note do
    field :id, :i64
    field :body, :string
  end
  query :recent_notes, args: { limit: :i64 }, returns: list(:Note), sql: "SELECT id, body FROM notes LIMIT :limit"
end
"##,
        ),
        (
            "app_views.rbst",
            "r2r-html",
            "web",
            "src/views.rs",
            r##"views "app_views", version: "0.1.0" do
  set :rust, :none
  layout :main, template: "<html><body>{{ yield }}</body></html>"
  view :hello, layout: :main, locals: [:name], template: "<h1>Hello {{ name }}</h1>"
end
"##,
        ),
        (
            "notify_jobs.rbst",
            "r2r-jobs",
            "web",
            "src/jobs.rs",
            r##"jobs "notify", version: "0.1.0" do
  set :rust, :none
  set :backend, :sqlite
  job :SendWelcome, queue: :mailers, retries: 3, effects: %i[io db_write] do
    arg :user_id, :i64
  end
end
"##,
        ),
    ];

    for (filename, expected_compiler, expected_domain, expected_file, src) in specs {
        let path = dir.join(filename);
        fs::write(&path, src).expect("write sibling spec");
        let path_s = path.to_str().unwrap();

        let (code, out, err) = run_r2r(&["check", path_s, "--pure"]);
        assert_eq!(code, 0, "check {filename} failed: stderr={err}");
        assert!(out.contains(expected_compiler), "{filename} check out={out}");

        let (code, out, err) = run_r2r(&["inspect", path_s, "--format", "json"]);
        assert_eq!(code, 0, "inspect {filename} failed: stderr={err}");
        let v: serde_json::Value = serde_json::from_str(&out).expect("valid inspect json");
        assert_eq!(v["compiler"], *expected_compiler);
        assert_eq!(v["domain"], *expected_domain);
        assert!(v["schema_fp"].as_str().unwrap().starts_with("r2r1:"));

        let out_dir = dir.join(format!("out-{filename}"));
        let (code, _out, err) =
            run_r2r(&["build", path_s, "-o", out_dir.to_str().unwrap(), "--emit-only"]);
        assert_eq!(code, 0, "build {filename} failed: stderr={err}");
        assert!(
            out_dir.join(expected_file).is_file(),
            "missing {expected_file} for {filename}"
        );
    }

    // r2r domains <dir> recognizes all 5 sibling web specs under native axum_dsl
    let (code, out, err) = run_r2r(&["domains", dir.to_str().unwrap()]);
    assert_eq!(code, 0, "domains scan failed: stderr={err}");
    assert!(out.contains("axum_dsl"), "out={out}");
    assert!(out.contains("engine=native"), "out={out}");
    assert!(!out.contains("unknown"), "unexpected unknown domains in out={out}");
}

#[test]
fn web_grammar_gbnf_root_and_reflection() {
    let (code, root_gbnf, err) = run_r2r(&["grammar", "--gbnf", "--root", "application"]);
    assert_eq!(code, 0, "grammar --root application failed: stderr={err}");
    assert!(root_gbnf.contains("root ::="), "root_gbnf={root_gbnf}");
    assert!(root_gbnf.contains("application"), "root_gbnf={root_gbnf}");

    let add_ex = fixtures_root().join("axum_dsl/examples/add/config/application.rbst");
    let (code, refl_gbnf, err) = run_r2r(&["grammar", "--gbnf", add_ex.to_str().unwrap()]);
    assert_eq!(code, 0, "grammar <web.rbst> failed: stderr={err}");
    assert!(refl_gbnf.contains("root ::="), "refl_gbnf={refl_gbnf}");
    assert!(refl_gbnf.contains("CalcParams"), "refl_gbnf={refl_gbnf}");
}

#[test]
fn real_axum_dsl_examples_add_and_notes_check_and_inspect() {
    let root = fixtures_root();
    let cases = [
        ("axum_dsl/examples/add/config/application.rbst", "calculator"),
        ("axum_dsl/examples/notes/config/application.rbst", "notes"),
    ];

    for (rel_path, expected_unit) in cases {
        let path = root.join(rel_path);
        assert!(path.is_file(), "missing fixture {}", path.display());
        let path_s = path.to_str().unwrap();

        let (code, out, err) = run_r2r(&["check", path_s]);
        assert_eq!(code, 0, "check {rel_path} failed: stderr={err}");
        assert!(out.contains("r2r-axum"), "out={out}");
        assert!(out.contains("fp=r2r1:"), "out={out}");

        let (code, out, err) = run_r2r(&["inspect", path_s, "--format", "json"]);
        assert_eq!(code, 0, "inspect {rel_path} failed: stderr={err}");
        let v: serde_json::Value = serde_json::from_str(&out).expect("valid inspect json");
        assert_eq!(v["compiler"], "r2r-axum");
        assert_eq!(v["domain"], "web");
        assert_eq!(v["root_keyword"], "server");
        assert_eq!(v["unit_name"], expected_unit);
        assert!(v["schema_fp"].as_str().unwrap().starts_with("r2r1:"));
    }
}
