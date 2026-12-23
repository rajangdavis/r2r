//! Negative `E-SECRET-LEAK`, zero-regression, reflection, and live `--locked --offline` oracle tests for CT-4a.

use crate::common;
use r2r_axum::{build_reflection, compile, emit_files, AxumDomain};
use r2r_core::reflect::Effect;
use r2r_core::Domain;
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

fn make_temp_dir(prefix: &str) -> PathBuf {
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let id = SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("r2r_axum_ct4_{prefix}_{}_{}", std::process::id(), id));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn assert_secret_leak(label: &str, src: &str) {
    let err = AxumDomain.check("leak.rbst", src).expect_err(label);
    let has_code = err.diagnostics.iter().any(|d| d.code.as_deref() == Some("E-SECRET-LEAK"));
    assert!(has_code, "{label}: expected E-SECRET-LEAK diagnostic, got: {err}");
}

#[test]
fn negative_secret_leak_diagnostics_reject_unsafe_operations() {
    let cases: &[(&str, &str)] = &[
        ("eq", "application \"a\" do\n  post \"/x\" do\n    s = SecretString.new(\"k\")\n    text(s == \"k\" ? \"y\" : \"n\")\n  end\nend"),
        ("ne", "application \"a\" do\n  post \"/x\" do\n    s = SecretString.new(\"k\")\n    if s != \"k\"\n      text \"n\"\n    else\n      text \"y\"\n    end\n  end\nend"),
        ("lt", "application \"a\" do\n  post \"/x\" do\n    s = SecretString.new(\"k\")\n    if s < \"z\"\n      text \"y\"\n    end\n  end\nend"),
        ("gt", "application \"a\" do\n  post \"/x\" do\n    s = SecretBytes.new(\"k\")\n    if s > \"a\"\n      text \"y\"\n    end\n  end\nend"),
        ("interp", "application \"a\" do\n  post \"/x\" do\n    s = SecretString.new(\"k\")\n    text \"val=#{s}\"\n  end\nend"),
        ("if_cond", "application \"a\" do\n  post \"/x\" do\n    s = SecretString.new(\"k\")\n    if s\n      text \"y\"\n    end\n  end\nend"),
        ("unless_cond", "application \"a\" do\n  post \"/x\" do\n    s = SecretString.new(\"k\")\n    unless s\n      text \"n\"\n    end\n  end\nend"),
        ("bang", "application \"a\" do\n  post \"/x\" do\n    s = SecretString.new(\"k\")\n    if !s\n      text \"n\"\n    end\n  end\nend"),
        ("and_op", "application \"a\" do\n  post \"/x\" do\n    s = SecretString.new(\"k\")\n    if s && true\n      text \"y\"\n    end\n  end\nend"),
        ("or_op", "application \"a\" do\n  post \"/x\" do\n    s = SecretString.new(\"k\")\n    if s || false\n      text \"y\"\n    end\n  end\nend"),
        ("ternary", "application \"a\" do\n  post \"/x\" do\n    s = SecretString.new(\"k\")\n    text(s ? \"y\" : \"n\")\n  end\nend"),
        ("puts", "application \"a\" do\n  post \"/x\" do\n    s = SecretString.new(\"k\")\n    puts(s)\n    text \"ok\"\n  end\nend"),
        ("io_puts", "application \"a\" do\n  post \"/x\" do\n    s = SecretString.new(\"k\")\n    Io.puts(s)\n    text \"ok\"\n  end\nend"),
        ("logger", "application \"a\" do\n  post \"/x\" do\n    s = SecretString.new(\"k\")\n    logger.info(s)\n    text \"ok\"\n  end\nend"),
        ("to_s", "application \"a\" do\n  post \"/x\" do\n    s = SecretString.new(\"k\")\n    text s.to_s\n  end\nend"),
        ("inspect", "application \"a\" do\n  post \"/x\" do\n    s = SecretBytes.new(\"k\")\n    text s.inspect\n  end\nend"),
        ("setting_eq", "application \"a\" do\n  secret :api_key, env: \"API_KEY\"\n  post \"/x\" do\n    k = setting(:api_key)\n    k2 = k\n    if k2 == params[:tok]\n      text \"ok\"\n    end\n  end\nend"),
        ("settings_dot_eq", "application \"a\" do\n  secret :api_key, env: \"API_KEY\"\n  post \"/x\" do\n    if settings.api_key == params[:tok]\n      text \"ok\"\n    end\n  end\nend"),
        ("helper_param_eq", "application \"a\" do\n  helper :bad_cmp, args: [:secret_string, :string], returns: :bool do |s, p|\n    s == p\n  end\n  get \"/x\" do\n    text \"ok\"\n  end\nend"),
        ("controller_before_action_eq", "application \"a\" do\n  controller :Hooks do\n    before_action :check_sig\n    def check_sig\n      k = SecretString.new(\"sec\")\n      head :unauthorized if k == \"x\"\n    end\n    def create\n      text \"ok\"\n    end\n  end\n  post \"/hooks\", controller: :Hooks, action: :create\nend"),
        ("resp_text", "application \"a\" do\n  post \"/x\" do\n    s = SecretString.new(\"k\")\n    text s\n  end\nend"),
        ("resp_html", "application \"a\" do\n  post \"/x\" do\n    s = SecretString.new(\"k\")\n    html s\n  end\nend"),
        ("resp_render_text", "application \"a\" do\n  post \"/x\" do\n    s = SecretString.new(\"k\")\n    render text: s\n  end\nend"),
        ("resp_render_json", "application \"a\" do\n  post \"/x\" do\n    s = SecretString.new(\"k\")\n    render json: { secret: s }\n  end\nend"),
        ("resp_render_json_nested", "application \"a\" do\n  post \"/x\" do\n    s = SecretBytes.new(\"k\")\n    render json: { items: [s] }\n  end\nend"),
        ("resp_redirect", "application \"a\" do\n  post \"/x\" do\n    s = SecretString.new(\"k\")\n    redirect_to s\n  end\nend"),
        ("resp_set_header", "application \"a\" do\n  post \"/x\" do\n    s = SecretString.new(\"k\")\n    set_header \"X-Secret\", s\n    text \"ok\"\n  end\nend"),
        ("resp_flash", "application \"a\" do\n  post \"/x\" do\n    s = SecretString.new(\"k\")\n    flash[:notice] = s\n    text \"ok\"\n  end\nend"),
    ];
    for (label, src) in cases {
        assert_secret_leak(label, src);
    }
}

#[test]
fn plain_app_zero_regression_and_ct_eq_only_omits_zeroize() {
    let plain_src = r#"
application "plain_app", version: "0.1.0" do
  set :rust, :none
  get "/health" do
    text "ok"
  end
end
"#;
    let plain_ir = compile("plain.rbst", plain_src).unwrap();
    let plain_files = emit_files(&plain_ir);
    assert!(!plain_files.contains_key("src/secret_rt.rs"), "plain app must omit src/secret_rt.rs");
    assert!(!plain_files["src/main.rs"].contains("mod secret_rt;"));
    assert!(!plain_files["Cargo.toml"].contains("subtle"), "plain app must omit subtle");
    assert!(!plain_files["Cargo.toml"].contains("zeroize"), "plain app must omit zeroize");
    assert!(!plain_files["Cargo.lock"].contains("name = \"subtle\""));
    assert!(!plain_files["Cargo.lock"].contains("name = \"zeroize\""));

    let ct_only_src = r#"
application "ct_only_app", version: "0.1.0" do
  set :rust, :none
  post "/cmp" do
    ok = Crypto.ct_eq("abc", "abc")
    render json: { ok: ok }
  end
end
"#;
    let ct_ir = compile("ct_only.rbst", ct_only_src).unwrap();
    let ct_files = emit_files(&ct_ir);
    assert!(ct_files.contains_key("src/secret_rt.rs"));
    assert!(ct_files["src/secret_rt.rs"].contains("pub fn ct_eq("));
    assert!(!ct_files["src/secret_rt.rs"].contains("R2rSecretString"));
    assert!(ct_files["Cargo.toml"].contains("subtle ="));
    assert!(!ct_files["Cargo.toml"].contains("zeroize"), "ct_eq-only app must omit zeroize");

    let sec_only_src = r#"
application "sec_only_app", version: "0.1.0" do
  set :rust, :none
  post "/len" do
    s = SecretString.new("top-secret")
    render json: { len: s.length }
  end
end
"#;
    let sec_ir = compile("sec_only.rbst", sec_only_src).unwrap();
    let sec_files = emit_files(&sec_ir);
    assert!(sec_files.contains_key("src/secret_rt.rs"));
    assert!(sec_files["src/secret_rt.rs"].contains("pub struct R2rSecretString"));
    assert!(!sec_files["src/secret_rt.rs"].contains("pub fn ct_eq("));
    assert!(sec_files["Cargo.toml"].contains("zeroize ="), "SecretString-only app must include zeroize");
    assert!(!sec_files["Cargo.toml"].contains("subtle"), "SecretString-only app must omit unused subtle");
    assert!(!sec_files["Cargo.lock"].contains("name = \"subtle\""), "SecretString-only lockfile must omit unused subtle");

    let lower_route_src = r#"
application "lower_crypto_route", version: "0.1.0" do
  set :rust, :none
  post "/cmp" do
    ok = crypto.ct_eq("abc", "abc")
    render json: { ok: ok }
  end
end
"#;
    assert!(
        AxumDomain.check("lower_route.rbst", lower_route_src).is_err(),
        "lowercase crypto.ct_eq in route must be rejected (singular Crypto.ct_eq only)"
    );

    let lower_helper_src = r#"
application "lower_crypto_helper", version: "0.1.0" do
  set :rust, :none
  helper :bad_cmp, args: [:secret_string, :string], returns: :bool do |s, p|
    crypto.ct_eq(s, p)
  end
  get "/x" do
    text "ok"
  end
end
"#;
    assert!(
        AxumDomain.check("lower_helper.rbst", lower_helper_src).is_err(),
        "lowercase crypto.ct_eq in helper must be rejected (singular Crypto.ct_eq only)"
    );
}

#[test]
fn reflection_marks_secret_and_constant_time_effects() {
    let src = r#"
application "ct4_reflect", version: "0.1.0" do
  set :rust, :none
  secret :webhook_key, env: "WEBHOOK_KEY"
  helper :verify_sig, args: [:secret_string, :string], returns: :bool do |sec, sig|
    Crypto.ct_eq(sec, sig)
  end
  post "/verify" do
    s = SecretString.new(setting(:webhook_key))
    render json: { ok: verify_sig(s, "abc"), len: s.length }
  end
end
"#;
    let ir = compile("ct4_reflect.rbst", src).unwrap();
    let table = build_reflection(&ir);
    assert_eq!(table.rust_items_count, 0);
    let ep = table.entrypoints.iter().find(|e| e.name == "POST /verify").unwrap();
    assert!(ep.effects.contains(&Effect::Secret));
    assert!(ep.effects.contains(&Effect::ConstantTime));
    let helper = table.helpers.iter().find(|h| h.name == "helper::verify_sig").unwrap();
    assert!(helper.effects.contains(&Effect::Secret));
    assert!(helper.effects.contains(&Effect::ConstantTime));
}

fn run_emitted_tests(prefix: &str, mut files: BTreeMap<String, String>, extra_tests: &str, expected_test: &str) {
    assert!(files.contains_key("Cargo.lock"), "{prefix}: Cargo.lock must be pinned");
    files.get_mut("src/main.rs").unwrap().push_str(extra_tests);
    let dir = make_temp_dir(prefix);
    for (rel, content) in &files {
        let full = dir.join(rel);
        if let Some(p) = full.parent() { std::fs::create_dir_all(p).unwrap(); }
        std::fs::write(full, content).unwrap();
    }
    let target_dir = common::shared_emitted_target_dir();
    let out = common::run_cargo_offline_first(&["test", "--locked"], &dir.join("Cargo.toml"), Some(&target_dir), true);
    let _ = std::fs::remove_dir_all(&dir);
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "{prefix} failed RUSTFLAGS=-Dwarnings cargo test --locked:\nSTDOUT:\n{stdout}\nSTDERR:\n{stderr}");
    assert!(stdout.contains(expected_test), "{prefix} did not execute `{expected_test}`:\n{stdout}");
}

#[test]
fn compiled_non_auth_web_and_sql_secret_oracle_runs_offline_locked() {
    let web_src = r#"
application "ct4_web_oracle", version: "0.1.0" do
  set :rust, :none
  helper :verify_tok, args: [:secret_string, :string], returns: :bool do |sec, tok|
    Crypto.ct_eq(sec, tok)
  end
  post "/check" do
    expected = SecretString.new("top-secret-token")
    raw_bytes = SecretBytes.new("byte-secret")
    provided = params[:token]
    ok = if Crypto.ct_eq(expected, provided) && verify_tok(expected, "top-secret-token")
      "ok"
    else
      "nope"
    end
    render json: { status: ok, len: expected.length, empty: expected.empty?, blen: raw_bytes.bytesize }
  end
end
"#;
    let web_ir = compile("ct4_web.rbst", web_src).unwrap();
    let web_files = emit_files(&web_ir);
    assert!(web_files["src/secret_rt.rs"].contains("subtle::ConstantTimeEq"));
    assert!(web_files["src/secret_rt.rs"].contains("zeroize::Zeroizing"));
    assert!(!web_files["src/secret_rt.rs"].contains("impl std::fmt::Display"));
    assert!(!web_files["src/secret_rt.rs"].contains("PartialEq"));
    run_emitted_tests("web_oracle", web_files, WEB_ORACLE_TESTS, "ct4_web_runtime_oracle");

    let sql_src = r#"
application "ct4_sql_oracle", version: "0.1.0" do
  set :rust, :none
  database :sqlite, path: ":memory:"
  secret :webhook_key, env: "CT4_WEBHOOK_KEY"
  params :HookParams do
    field :sig, :string, in: :json
  end
  post "/hook", params: :HookParams do
    expected = SecretString.new(setting(:webhook_key))
    matched = Crypto.ct_eq(expected, params[:sig])
    render json: { matched: matched, len: expected.length }
  end
end
"#;
    let sql_ir = compile("ct4_sql.rbst", sql_src).unwrap();
    let sql_files = emit_files(&sql_ir);
    run_emitted_tests("sql_oracle", sql_files, SQL_ORACLE_TESTS, "ct4_sql_runtime_oracle");
}

const WEB_ORACLE_TESTS: &str = r#"
#[cfg(test)]
mod ct4_web_tests {
    use super::*;
    use std::io::{Read, Write};

    async fn http_post(addr: std::net::SocketAddr, path: &str, ct: &str, body: &str) -> (u16, String) {
        let path = path.to_string();
        let ct = ct.to_string();
        let body = body.to_string();
        tokio::task::spawn_blocking(move || {
            let mut stream = std::net::TcpStream::connect(addr).unwrap();
            let req = format!("POST {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\nContent-Type: {ct}\r\nContent-Length: {}\r\n\r\n{body}", body.len());
            stream.write_all(req.as_bytes()).unwrap();
            let mut buf = Vec::new();
            stream.read_to_end(&mut buf).unwrap();
            let raw = String::from_utf8_lossy(&buf).into_owned();
            let (head, resp_body) = raw.split_once("\r\n\r\n").unwrap_or((&raw, ""));
            let status: u16 = head.lines().next().unwrap_or("").split_whitespace().nth(1).and_then(|s| s.parse().ok()).unwrap_or(0);
            (status, resp_body.to_string())
        }).await.unwrap()
    }

    #[tokio::test]
    async fn ct4_web_runtime_oracle() {
        assert!(crate::secret_rt::ct_eq(b"alpha", b"alpha"));
        assert!(!crate::secret_rt::ct_eq(b"alpha", b"alphb"));
        assert!(!crate::secret_rt::ct_eq(b"alpha", b"alpha2"));
        let sec = crate::secret_rt::R2rSecretString::new("super-secret");
        assert_eq!(format!("{sec:?}"), "[REDACTED]");
        let sb = crate::secret_rt::R2rSecretBytes::from_str_bytes("bytes");
        assert_eq!(format!("{sb:?}"), "[REDACTED]");

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let app = routes::router();
        tokio::spawn(async move { let _ = axum::serve(listener, app).await; });

        let (st_ok, body_ok) = http_post(addr, "/check?token=top-secret-token", "text/plain", "").await;
        assert_eq!(st_ok, 200);
        let v_ok: serde_json::Value = serde_json::from_str(&body_ok).unwrap();
        assert_eq!(v_ok["status"], "ok");
        assert_eq!(v_ok["len"], 16);
        assert_eq!(v_ok["empty"], false);
        assert_eq!(v_ok["blen"], 11);

        let (st_bad, body_bad) = http_post(addr, "/check?token=top-secret-tokem", "text/plain", "").await;
        assert_eq!(st_bad, 200);
        let v_bad: serde_json::Value = serde_json::from_str(&body_bad).unwrap();
        assert_eq!(v_bad["status"], "nope");
    }
}
"#;

const SQL_ORACLE_TESTS: &str = r##"
#[cfg(test)]
mod ct4_sql_tests {
    use super::*;
    use std::io::{Read, Write};

    async fn http_post_json(addr: std::net::SocketAddr, path: &str, body: &str) -> (u16, String) {
        let path = path.to_string();
        let body = body.to_string();
        tokio::task::spawn_blocking(move || {
            let mut stream = std::net::TcpStream::connect(addr).unwrap();
            let req = format!("POST {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}", body.len());
            stream.write_all(req.as_bytes()).unwrap();
            let mut buf = Vec::new();
            stream.read_to_end(&mut buf).unwrap();
            let raw = String::from_utf8_lossy(&buf).into_owned();
            let (head, resp_body) = raw.split_once("\r\n\r\n").unwrap_or((&raw, ""));
            let status: u16 = head.lines().next().unwrap_or("").split_whitespace().nth(1).and_then(|s| s.parse().ok()).unwrap_or(0);
            (status, resp_body.to_string())
        }).await.unwrap()
    }

    #[tokio::test]
    async fn ct4_sql_runtime_oracle() {
        std::env::set_var("CT4_WEBHOOK_KEY", "whsec_live_12345");
        let db_handle = db::open_db().await.unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let app = routes::router(std::sync::Arc::new(db_handle));
        tokio::spawn(async move { let _ = axum::serve(listener, app).await; });

        let (st_ok, body_ok) = http_post_json(addr, "/hook", r#"{"sig":"whsec_live_12345"}"#).await;
        assert_eq!(st_ok, 200);
        let v_ok: serde_json::Value = serde_json::from_str(&body_ok).unwrap();
        assert_eq!(v_ok["matched"], true);
        assert_eq!(v_ok["len"], 16);

        let (st_bad, body_bad) = http_post_json(addr, "/hook", r#"{"sig":"whsec_live_12346"}"#).await;
        assert_eq!(st_bad, 200);
        let v_bad: serde_json::Value = serde_json::from_str(&body_bad).unwrap();
        assert_eq!(v_bad["matched"], false);
    }
}
"##;
