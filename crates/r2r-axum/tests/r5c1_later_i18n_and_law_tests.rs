use crate::common;
use r2r_axum::{compile, emit};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

fn make_temp_dir(label: &str) -> PathBuf {
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let n = SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("r2r_axum_r5c1_{label}_{}_{}", std::process::id(), n));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn later_i18n_clone_and_negated_header_law_live_oracle() {
    let dir = make_temp_dir("live_oracle");
    std::fs::create_dir_all(dir.join("config/locales")).unwrap();
    std::fs::write(dir.join("config/locales/en.yml"), "en:\n  bg: \"queued\"\n  fg: \"done\"\n").unwrap();
    let app_src = r##"
application "r5c1_oracle" do
  set :rust, :none
  database :sqlite, path: "r5c1.sqlite3"

  post "/notify" do
    later do
      msg = t("bg")
      _n = msg.length
    end
    render plain: t("fg")
  end

  post "/notify_bg_only" do
    later do
      msg = t("bg")
      _empty = msg.empty?
    end
    head :no_content
  end

  get "/missing" do
    head :not_found
  end

  law :later_and_absent_headers do
    posted = respond(:post, "/notify")
    assert_eq posted.status, 200
    assert posted.body.include?("done")
    assert !posted.header_present?("set-cookie")
    assert !posted.header_present?("location")

    bg_only = respond(:post, "/notify_bg_only")
    assert_eq bg_only.status, 204
    assert !bg_only.header_present?("set-cookie")

    miss = respond(:get, "/missing")
    assert_eq miss.status, 404
    assert !miss.header_present?("set-cookie")
    assert !miss.header_present?("location")
  end
end
"##;
    let app_path = dir.join("config/application.rbst");
    std::fs::write(&app_path, app_src).unwrap();
    let ir = compile(&app_path.to_string_lossy(), app_src).expect("r5c1 oracle app must compile");
    let files = emit::files(&ir);
    let routes = &files["src/routes.rs"];
    assert!(routes.contains("let headers = headers.clone();"), "later must clone headers before tokio::spawn");
    assert!(routes.contains("let uri = uri.clone();"), "later must clone uri before tokio::spawn");
    assert!(files["src/main.rs"].contains(".is_none()"), "negated header_present? must emit is_none()");

    let out_dir = make_temp_dir("emitted");
    for (rel, content) in &files {
        let full = out_dir.join(rel);
        if let Some(parent) = full.parent() {
            std::fs::create_dir_all(parent).unwrap();
        }
        std::fs::write(full, content).unwrap();
    }
    let _ = std::fs::remove_dir_all(&dir);
    let target_dir = common::shared_emitted_target_dir();
    let test_out = common::run_cargo_offline_first(&["test", "--locked"], &out_dir.join("Cargo.toml"), Some(&target_dir), true);
    let stdout = String::from_utf8_lossy(&test_out.stdout).to_string();
    let stderr = String::from_utf8_lossy(&test_out.stderr).to_string();
    if test_out.status.success() {
        let _ = std::fs::remove_dir_all(&out_dir);
    }
    assert!(
        test_out.status.success(),
        "r5c1 live oracle failed RUSTFLAGS=-Dwarnings cargo test --locked:\nSTDOUT:\n{stdout}\nSTDERR:\n{stderr}"
    );
}

#[test]
fn negated_law_assertion_rejects_unsupported_forms() {
    let bad_neg_body = r##"
application "bad_neg_body" do
  set :rust, :none
  get "/ok" do
    render plain: "ok"
  end
  law :bad do
    r = respond(:get, "/ok")
    assert !r.body.include?("nope")
  end
end
"##;
    let err1 = compile("bad_neg_body.rbst", bad_neg_body).expect_err("must reject negated body.include?");
    assert!(err1.to_string().contains("header_present?"), "unexpected err: {err1}");

    let bad_neg_arg = r##"
application "bad_neg_arg" do
  set :rust, :none
  get "/ok" do
    render plain: "ok"
  end
  law :bad do
    r = respond(:get, "/ok")
    assert !r.header_present?(123)
  end
end
"##;
    let err2 = compile("bad_neg_arg.rbst", bad_neg_arg).expect_err("must reject non-string header_present? arg");
    assert!(err2.to_string().contains("string"), "unexpected err: {err2}");
}
