use serde_json::{json, Value};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

fn r2r_bin() -> &'static str {
    env!("CARGO_BIN_EXE_r2r")
}

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(label: &str) -> Self {
        let n = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir()
            .join("r2r-cli-tier0-web-tests")
            .join(format!("{label}-{}-{n}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create test temp dir");
        Self(dir)
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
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

fn write_file(path: &Path, content: &str) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).expect("create parent dir");
    }
    fs::write(path, content).expect("write test fixture");
}

#[test]
fn web_app_tier0_suite_views_params_redirect_not_found_and_auth_guards() {
    let tmp = TempDirGuard::new("web-app");
    write_file(
        &tmp.0.join("app/views/layouts/application.html"),
        "<!doctype html><html><head><title>{{ title }}</title></head><body>{{ yield }}</body></html>",
    );
    write_file(
        &tmp.0.join("app/views/pages/home.html"),
        "<main><h1>{{ title }}</h1><p>{{ banner }}</p></main>",
    );
    write_file(&tmp.0.join("docs/readme.txt"), "r2r deterministic web docs");

    let app_src = r##"
application "portal_demo", version: "0.1.0" do
  set :rust, :none
  set :layout, "layouts/application"

  auth do
    scope :read, bit: 0
    scope :write, bit: 3
    role :viewer, scopes: [:read]
    role :editor, scopes: [:read, :write]
  end

  get "/" do
    render "pages/home", locals: {
      title: "Portal Home",
      banner: "<script>alert(1)</script>"
    }
  end

  get "/dialects/:slug" do
    case params[:slug]
    when "axum"
      html "<h1>Axum</h1>"
    when "sql"
      json status: "ok", dialect: "sql"
    else
      not_found
    end
  end

  get "/old" do
    redirect_to "/dialects/axum", status: 301
  end

  get "/readme" do
    file_text "docs/readme.txt"
  end

  get "/admin/articles",
      require_auth: true,
      require_role: :editor,
      require_scope: :write,
      pack: :editorial do
    text "secret-articles"
  end

  not_found do
    text "custom-404", status: 404
  end
end
"##;
    let app_path = tmp.0.join("config/application.rbst");
    write_file(&app_path, app_src);
    let app_s = app_path.to_str().unwrap();

    // Missing --tier0 flag must fail clearly
    let (code, _, err) = run_r2r(&["test", app_s]);
    assert_ne!(code, 0, "expected error without --tier0");
    assert!(err.contains("--tier0"), "stderr={err}");

    // Zero-config smoke mode (static GETs + unauth 401 probe + not_found probe)
    let (code, out, err) = run_r2r(&["test", "--tier0", app_s, "--format", "json"]);
    assert_eq!(code, 0, "smoke failed: stdout={out}
stderr={err}");
    let smoke: Value = serde_json::from_str(&out).expect("smoke json");
    assert_eq!(smoke["domain"], "application");
    assert_eq!(smoke["tier"], "tier0");
    assert_eq!(smoke["ok"], true);
    assert_eq!(smoke["failed"], 0);
    assert!(smoke["passed"].as_u64().unwrap() >= 4);
    assert_eq!(smoke["trace_sha256"].as_str().unwrap().len(), 64);

    // Rich JSON --suite covering views/escaping, params/case, redirect header, file_text, 404, and 401/403/200 auth
    let suite = json!([
        {
            "name": "home renders layout and escapes XSS",
            "method": "GET",
            "path": "/",
            "expect_status": 200,
            "expect_title": "Portal Home",
            "expect_tag": ["main", "h1"],
            "expect_contains": ["Portal Home", "&lt;script&gt;alert(1)&lt;/script&gt;"],
            "expect_not_contains": "<script>alert(1)</script>"
        },
        {
            "name": "param case axum",
            "method": "GET",
            "path": "/dialects/axum",
            "expect_status": 200,
            "expect_tag": "h1",
            "expect_contains": "Axum"
        },
        {
            "name": "param case sql json",
            "method": "GET",
            "path": "/dialects/sql",
            "expect_status": 200,
            "expect_header": { "content-type": "application/json" },
            "expect_contains": "\"dialect\":\"sql\""
        },
        {
            "name": "param case fallback 404",
            "method": "GET",
            "path": "/dialects/missing",
            "expect_status": 404,
            "expect_contains": "custom-404"
        },
        {
            "name": "redirect_to 301 location header",
            "method": "GET",
            "path": "/old",
            "expect_status": 301,
            "expect_header": { "location": "/dialects/axum" }
        },
        {
            "name": "file_text preloads local file",
            "method": "GET",
            "path": "/readme",
            "expect_status": 200,
            "expect_contains": "r2r deterministic web docs"
        },
        {
            "name": "guarded route rejects unauth with 401",
            "method": "GET",
            "path": "/admin/articles",
            "expect_status": 401,
            "expect_contains": "unauthorized"
        },
        {
            "name": "guarded route rejects wrong role with 403",
            "method": "GET",
            "path": "/admin/articles",
            "principal": { "subject": "u1", "role": "viewer", "scope_mask": 8, "pack": "editorial" },
            "expect_status": 403
        },
        {
            "name": "guarded route rejects missing scope with 403",
            "method": "GET",
            "path": "/admin/articles",
            "principal": { "subject": "u2", "role": "editor", "scope_mask": 1, "pack": "editorial" },
            "expect_status": 403
        },
        {
            "name": "guarded route allows authorized principal with 200",
            "method": "GET",
            "path": "/admin/articles",
            "principal": { "subject": "u3", "role": "editor", "scope_mask": 9, "pack": "editorial" },
            "expect_status": 200,
            "expect_contains": "secret-articles"
        },
        {
            "name": "unmatched path hits not_found",
            "method": "GET",
            "path": "/nope",
            "expect_status": 404,
            "expect_contains": "custom-404"
        }
    ]);
    let suite_path = tmp.0.join("suite.json");
    write_file(&suite_path, &serde_json::to_string_pretty(&suite).unwrap());

    let (code, out, err) = run_r2r(&[
        "test",
        "--tier0",
        app_s,
        "--suite",
        suite_path.to_str().unwrap(),
        "--format",
        "json",
    ]);
    assert_eq!(code, 0, "suite failed: stdout={out}
stderr={err}");
    let rep: Value = serde_json::from_str(&out).expect("suite json");
    assert_eq!(rep["passed"], 11);
    assert_eq!(rep["total"], 11);
    assert_eq!(rep["failed"], 0);
    assert!(
        rep["elapsed_us"].as_u64().unwrap() < 50_000,
        "portal_demo 11-case Tier-0 suite should stay < 50 ms even in debug, got {} us",
        rep["elapsed_us"]
    );

    // Negative test: failing assertion exits non-zero
    let bad_suite = json!([
        { "method": "GET", "path": "/old", "expect_status": 200 }
    ]);
    let bad_path = tmp.0.join("bad_suite.json");
    write_file(&bad_path, &serde_json::to_string(&bad_suite).unwrap());
    let (code, _, err) = run_r2r(&[
        "test",
        "--tier0",
        app_s,
        "--suite",
        bad_path.to_str().unwrap(),
        "--format",
        "text",
    ]);
    assert_ne!(code, 0, "expected failure exit code on assertion mismatch");
    assert!(err.contains("expected status 200, got 301"), "stderr={err}");
}

#[test]
fn standalone_views_tier0_smoke_and_suite() {
    let tmp = TempDirGuard::new("views");
    let views_src = r##"
views "demo_views", version: "0.1.0" do
  layout :base, template: <<~HTML
    <html><head><title>{{ title }}</title></head><body>{{ yield }}</body></html>
  HTML

  view :hero, layout: :base, locals: { title: :string, body: :string }, template: <<~HTML
    <section><h1>{{ title }}</h1><p>{{ body }}</p></section>
  HTML

  view :echo, layout: false, locals: { payload: :string }, template: <<~HTML
    <span>{{ payload }}</span>
  HTML
end
"##;
    let views_path = tmp.0.join("views.rbst");
    write_file(&views_path, views_src);
    let views_s = views_path.to_str().unwrap();

    // Smoke mode evaluates all render_* views with deterministic stub args
    let (code, out, err) = run_r2r(&["test", "--tier0", views_s, "--format", "json"]);
    assert_eq!(code, 0, "views smoke failed: stdout={out}
stderr={err}");
    let smoke: Value = serde_json::from_str(&out).expect("views json");
    assert_eq!(smoke["domain"], "views");
    assert_eq!(smoke["passed"], 2);
    assert_eq!(smoke["failed"], 0);

    // Suite mode verifies HTML structure and XSS escaping
    let suite = json!([
        {
            "view": "hero",
            "args": ["Hello Views", "<b>safe</b>"],
            "expect_title": "Hello Views",
            "expect_tag": ["section", "h1"],
            "expect_contains": "&lt;b&gt;safe&lt;/b&gt;",
            "expect_not_contains": "<b>safe</b>"
        },
        {
            "view": "echo",
            "args": ["<img src=x onerror=alert(1)>"],
            "expect_tag": "span",
            "expect_contains": "&lt;img src=x onerror=alert(1)&gt;",
            "expect_not_contains": "<img"
        }
    ]);
    let suite_path = tmp.0.join("views_suite.json");
    write_file(&suite_path, &serde_json::to_string_pretty(&suite).unwrap());

    let (code, out, err) = run_r2r(&[
        "test",
        "--tier0",
        views_s,
        "--suite",
        suite_path.to_str().unwrap(),
        "--format",
        "text",
    ]);
    assert_eq!(code, 0, "views suite failed: stdout={out}
stderr={err}");
    assert!(out.contains("result: PASS  passed=2/2"), "out={out}");
}

#[test]
fn guarded_mcp_tier0_smoke_and_suite() {
    let tmp = TempDirGuard::new("mcp");
    let mcp_src = r##"
mcp "secure_ops" do
  auth do
    scope :read, bit: 0
    role :admin, scopes: [:read]
  end

  params :TextParams do
    field :text, :string
  end

  tool :echo, params: :TextParams, description: "Open echo", read_only: true do
    body do |text|
      "echo: #{text}"
    end
  end

  tool :admin_secret,
       params: :TextParams,
       description: "Admin secret",
       require_auth: true,
       require_role: :admin,
       require_scope: :read,
       pack: :ops do
    body do |text|
      "classified:#{text}"
    end
  end

  transport :stdio
end
"##;
    let mcp_path = tmp.0.join("secure_ops.rbst");
    write_file(&mcp_path, mcp_src);
    let mcp_s = mcp_path.to_str().unwrap();

    // Smoke mode checks open tool succeeds and guarded tool rejects unauthenticated
    let (code, out, err) = run_r2r(&["test", "--tier0", mcp_s, "--format", "json"]);
    assert_eq!(code, 0, "mcp smoke failed: stdout={out}
stderr={err}");
    let smoke: Value = serde_json::from_str(&out).expect("mcp smoke json");
    assert_eq!(smoke["domain"], "mcp");
    assert_eq!(smoke["passed"], 2);
    assert_eq!(smoke["failed"], 0);

    // Suite mode verifies unauth rejection, wrong-role rejection, and authorized success
    let suite = json!([
        {
            "name": "open echo succeeds",
            "tool": "echo",
            "args": ["ping"],
            "expect_error": false,
            "expect_contains": "echo: ping"
        },
        {
            "name": "guarded tool rejects unauthenticated",
            "tool": "admin_secret",
            "args": ["vault"],
            "expect_error": true
        },
        {
            "name": "guarded tool rejects wrong role",
            "tool": "admin_secret",
            "args": ["vault"],
            "principal": { "subject": "u1", "role": "guest", "scope_mask": 1, "pack": "ops" },
            "expect_error": true
        },
        {
            "name": "guarded tool allows authorized admin",
            "tool": "admin_secret",
            "args": ["vault"],
            "principal": { "subject": "u2", "role": "admin", "scope_mask": 1, "pack": "ops" },
            "expect_error": false,
            "expect_contains": "classified:vault"
        }
    ]);
    let suite_path = tmp.0.join("mcp_suite.json");
    write_file(&suite_path, &serde_json::to_string_pretty(&suite).unwrap());

    let (code, out, err) = run_r2r(&[
        "test",
        "--tier0",
        mcp_s,
        "--suite",
        suite_path.to_str().unwrap(),
        "--format",
        "json",
    ]);
    assert_eq!(code, 0, "mcp suite failed: stdout={out}
stderr={err}");
    let rep: Value = serde_json::from_str(&out).expect("mcp suite json");
    assert_eq!(rep["passed"], 4);
    assert_eq!(rep["total"], 4);
    assert_eq!(rep["failed"], 0);
}

#[test]
fn r2rkernel_org_tier0_latency_and_differential() {
    let site_root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../../r2rkernel_org");
    if !site_root.exists() {
        eprintln!(
            "skipping r2rkernel_org differential test: sibling repo not present at {}",
            site_root.display()
        );
        return;
    }
    let app_path = site_root.join("config/application.rbst");
    assert!(
        app_path.is_file(),
        "r2rkernel_org sibling exists but missing {}",
        app_path.display()
    );
    let app_s = app_path.to_str().unwrap();

    // 1. Differential metadata check: Tier-0 lowered routes match Tier-1 r2r-axum compile IR
    let src = fs::read_to_string(&app_path).expect("read r2rkernel_org application.rbst");
    let tier1_ir = r2r_axum::compile(app_s, &src).expect("Tier-1 r2r_axum::compile");
    let tier0_ir = r2r_axum::lower_to_ir(&app_path, &src).expect("Tier-0 r2r_axum::lower_to_ir");
    assert_eq!(
        tier0_ir.routes.len(),
        tier1_ir.routes.len(),
        "Tier-0 and Tier-1 route counts must match"
    );
    for (t0, t1) in tier0_ir.routes.iter().zip(tier1_ir.routes.iter()) {
        assert_eq!(t0.method, t1.method.as_upper());
        assert_eq!(t0.path, t1.path);
    }
    assert_eq!(tier0_ir.not_found_fn.is_some(), tier1_ir.not_found.is_some());

    // 2. Smoke run via r2r test --tier0 <r2rkernel_org/config/application.rbst> (< 50 ms!)
    let (code, out, err) = run_r2r(&["test", "--tier0", app_s, "--format", "json"]);
    assert_eq!(code, 0, "r2rkernel_org smoke failed: stdout={out}
stderr={err}");
    let smoke: Value = serde_json::from_str(&out).expect("r2rkernel_org smoke json");
    assert_eq!(smoke["domain"], "application");
    assert_eq!(smoke["ok"], true);
    assert_eq!(smoke["failed"], 0);
    let smoke_us = smoke["elapsed_us"].as_u64().expect("elapsed_us");
    let smoke_total = smoke["total"].as_u64().expect("smoke total").max(1);
    let max_total_us: u64 = if cfg!(debug_assertions) { 500_000 } else { 50_000 };
    assert!(
        smoke_us < max_total_us,
        "expected r2rkernel_org Tier-0 smoke < {} ms, got {smoke_us} us",
        max_total_us / 1_000
    );
    assert!(
        smoke_us / smoke_total < 50_000,
        "expected r2rkernel_org Tier-0 avg per-route < 50 ms, got {} us/route",
        smoke_us / smoke_total
    );

    // 3. Differential suite over real r2rkernel_org routes (views, 301 redirects, file_text, XML, 404)
    let tmp = TempDirGuard::new("r2rkernel-org-suite");
    let suite = json!([
        {
            "name": "home page renders",
            "method": "GET",
            "path": "/",
            "expect_status": 200,
            "expect_tag": ["html", "h1"],
            "expect_contains": "Code that"
        },
        {
            "name": "canonical redirect /start -> /start/",
            "method": "GET",
            "path": "/start",
            "expect_status": 301,
            "expect_header": { "location": "/start/" }
        },
        {
            "name": "domain param redirect /domains/web -> /domains/web/",
            "method": "GET",
            "path": "/domains/web",
            "expect_status": 301,
            "expect_header": { "location": "/domains/web/" }
        },
        {
            "name": "legacy redirect /dialects/axum_dsl -> /domains/web/",
            "method": "GET",
            "path": "/dialects/axum_dsl",
            "expect_status": 301,
            "expect_header": { "location": "/domains/web/" }
        },
        {
            "name": "unknown domain renders 404",
            "method": "GET",
            "path": "/domains/no-such-domain",
            "expect_status": 404
        },
        {
            "name": "healthcheck /up",
            "method": "GET",
            "path": "/up",
            "expect_status": 200,
            "expect_contains": "ok"
        },
        {
            "name": "robots.txt",
            "method": "GET",
            "path": "/robots.txt",
            "expect_status": 200,
            "expect_contains": "Sitemap: https://r2rkernel.org/sitemap.xml"
        },
        {
            "name": "sitemap.xml",
            "method": "GET",
            "path": "/sitemap.xml",
            "expect_status": 200,
            "expect_header": { "content-type": "application/xml; charset=utf-8" },
            "expect_contains": "<urlset"
        },
        {
            "name": "llms.txt",
            "method": "GET",
            "path": "/llms.txt",
            "expect_status": 200,
            "expect_contains": "r2rkernel.org"
        },
        {
            "name": "source page embeds config/application.rbst via file_text",
            "method": "GET",
            "path": "/source/",
            "expect_status": 200,
            "expect_contains": "application"
        },
        {
            "name": "unmatched route hits not_found 404",
            "method": "GET",
            "path": "/definitely-missing-page",
            "expect_status": 404
        }
    ]);
    let suite_path = tmp.0.join("r2rkernel_org_suite.json");
    write_file(&suite_path, &serde_json::to_string_pretty(&suite).unwrap());

    let (code, out, err) = run_r2r(&[
        "test",
        "--tier0",
        app_s,
        "--suite",
        suite_path.to_str().unwrap(),
        "--format",
        "json",
    ]);
    assert_eq!(code, 0, "r2rkernel_org suite failed: stdout={out}
stderr={err}");
    let rep: Value = serde_json::from_str(&out).expect("r2rkernel_org suite json");
    assert_eq!(rep["passed"], 11);
    assert_eq!(rep["total"], 11);
    assert_eq!(rep["failed"], 0);
    let suite_us = rep["elapsed_us"].as_u64().expect("suite elapsed_us");
    assert!(
        suite_us < max_total_us,
        "expected r2rkernel_org Tier-0 suite < {} ms, got {suite_us} us",
        max_total_us / 1_000
    );
    assert!(
        suite_us / 11 < 50_000,
        "expected r2rkernel_org Tier-0 suite avg < 50 ms/case, got {} us/case",
        suite_us / 11
    );
    eprintln!(
        "r2rkernel_org Tier-0: smoke={} us ({} cases), suite={} us (11 cases)",
        smoke_us,
        smoke["total"],
        suite_us
    );
}
