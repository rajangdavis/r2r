//! Executable `-Dwarnings` `--locked` integration oracles for Prism AST body scanning.

use crate::common;
use r2r_axum::{compile, emit};
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};

static TMP_COUNTER: AtomicUsize = AtomicUsize::new(0);

fn make_temp_dir(prefix: &str) -> PathBuf {
    let id = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("r2r_axum_body_scan_{prefix}_{}_{}", std::process::id(), id));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn run_emitted_cargo(subcmd_and_flags: &[&str], files: &BTreeMap<String, String>, label: &str) {
    let out_dir = make_temp_dir(label);
    for (rel, content) in files {
        let full = out_dir.join(rel);
        if let Some(parent) = full.parent() {
            std::fs::create_dir_all(parent).unwrap();
        }
        std::fs::write(full, content).unwrap();
    }
    let target_dir = common::shared_emitted_target_dir();
    let out = common::run_cargo_offline_first(
        subcmd_and_flags,
        &out_dir.join("Cargo.toml"),
        Some(&target_dir),
        true,
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    if out.status.success() {
        let _ = std::fs::remove_dir_all(&out_dir);
    }
    assert!(
        out.status.success(),
        "{label}: cargo {:?} failed under RUSTFLAGS=-Dwarnings:\nSTDOUT:\n{stdout}\nSTDERR:\n{stderr}",
        subcmd_and_flags
    );
}

#[test]
fn static_docs_literals_compile_without_web_crypto_or_cp5c() {
    let src = r##"
application "docs_literals_app" do
  view :docs, template: "<pre>{{ example_code }}</pre>", locals: { example_code: :string }
  get "/docs" do
    render html: :docs, locals: {
      example_code: "cookie(:who); session[:id]; webhook_post(\"https://example.com\"); web_push(:sub, \"hi\"); params.expect(:a); flash[:notice]"
    }
  end
end
"##;
    let ir = compile("docs_literals_app.rbst", src).expect("docs literals app must compile");
    assert!(!ir.needs_web_crypto(), "string literals must not trigger web_crypto");
    assert!(!ir.cp5c_needs_reqwest(), "string literals must not trigger reqwest");
    assert!(!ir.needs_cp5c_runtime(), "string literals must not trigger cp5c_runtime");
    let files = emit::files(&ir);
    assert!(!files["src/main.rs"].contains("init_web_keys"));
    assert!(!files.contains_key("src/cp5c_rt.rs"));
    assert!(
        files["src/routes.rs"].contains("params.expect(:a)"),
        "emitted routes must preserve params.expect(:a) verbatim in string literals:\n{}",
        files["src/routes.rs"]
    );
    run_emitted_cargo(&["test", "--locked"], &files, "static_docs_literals");
}

#[test]
fn standalone_params_expect_compiles_with_cp5c_rt() {
    let src = r##"
application "standalone_expect_app" do
  post "/items" do
    item = params.expect(item: [:title])
    render json: { title: item["title"] }
  end
end
"##;
    let ir = compile("standalone_expect_app.rbst", src).expect("standalone params.expect app must compile");
    assert!(ir.needs_cp5c_runtime(), "standalone params.expect must trigger needs_cp5c_runtime");
    let files = emit::files(&ir);
    assert!(files.contains_key("src/cp5c_rt.rs"), "standalone params.expect must emit src/cp5c_rt.rs");
    run_emitted_cargo(&["check", "--locked"], &files, "standalone_params_expect");
}

#[test]
fn minimal_multi_step_law_compiles_and_passes_under_dwarnings() {
    let src = r##"
application "minimal_law_app" do
  get "/ping" do
    render plain: "pong"
  end
  law :multi_step_ping do
    seed = respond(:get, "/ping")
    r = respond(:get, "/ping")
    assert_eq r.status, 200
  end
end
"##;
    let ir = compile("minimal_law_app.rbst", src).expect("minimal law app must compile");
    let files = emit::files(&ir);
    run_emitted_cargo(&["test", "--locked"], &files, "minimal_multi_step_law");
}

#[test]
fn api_only_allows_flash_in_string_literal_and_rejects_real_flash() {
    let ok_src = r##"
application "api_only_ok" do
  set :api_only, true
  get "/docs" do
    render json: { example: "flash[:notice]" }
  end
end
"##;
    compile("api_only_ok.rbst", ok_src)
        .expect("flash[:notice] inside string literal must pass under api_only");

    let bad_src = r##"
application "api_only_bad" do
  set :api_only, true
  get "/bad" do
    render plain: flash[:notice] || ""
  end
end
"##;
    let err = compile("api_only_bad.rbst", bad_src)
        .expect_err("real flash[:notice] must be rejected under api_only");
    assert_eq!(
        err.diagnostics.first().and_then(|d| d.code.as_deref()),
        Some("E-API-ONLY-FLASH")
    );
}
