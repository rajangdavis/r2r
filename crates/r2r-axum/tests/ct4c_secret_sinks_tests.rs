//! CT-4c whole-system `E-SECRET-LEAK` sink/taint tests and `Crypto.sha256_hex` live oracle.

use crate::common;
use r2r_axum::{build_reflection, compile, emit_files, lower_to_ir, AxumDomain};
use r2r_core::reflect::Effect;
use r2r_core::Domain;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

const NIST_ABC_SHA256: &str = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";

fn make_temp_dir(prefix: &str) -> PathBuf {
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let id = SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("r2r_axum_ct4c_{prefix}_{}_{}", std::process::id(), id));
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
fn negative_http_job_sql_sinks_and_taint_propagation_emit_secret_leak() {
    let cases: &[(&str, &str)] = &[
        ("render_json", "application \"a\" do\n  post \"/x\" do\n    s = SecretString.new(\"k\")\n    render_json({ tok: s })\n  end\nend"),
        ("set_cookie", "application \"a\" do\n  post \"/x\" do\n    s = SecretString.new(\"k\")\n    set_cookie(\"sid\", s)\n    text \"ok\"\n  end\nend"),
        ("session_assign", "application \"a\" do\n  post \"/x\" do\n    s = SecretString.new(\"k\")\n    session[:tok] = s\n    text \"ok\"\n  end\nend"),
        ("headers_call", "application \"a\" do\n  post \"/x\" do\n    s = SecretString.new(\"k\")\n    headers(\"X-Secret\", s)\n    text \"ok\"\n  end\nend"),
        ("headers_assign", "application \"a\" do\n  post \"/x\" do\n    s = SecretString.new(\"k\")\n    headers[\"X-Secret\"] = s\n    text \"ok\"\n  end\nend"),
        ("raise_secret", "application \"a\" do\n  post \"/x\" do\n    s = SecretString.new(\"k\")\n    raise s\n  end\nend"),
        ("broadcast", "application \"a\" do\n  channel :room_events, path: \"/events/:room\"\n  post \"/x\" do\n    s = SecretString.new(\"k\")\n    broadcast :room_events, \"r1\", \"msg\", s\n    text \"ok\"\n  end\nend"),
        ("broadcast_append", "application \"a\" do\n  post \"/x\" do\n    s = SecretString.new(\"k\")\n    broadcast_append_to \"room:1\", target: \"msgs\", html: s\n    text \"ok\"\n  end\nend"),
        ("deliver_webhook", "application \"a\" do\n  webhook :crm_out, url_env: \"CRM_URL\", secret_env: \"CRM_SECRET\"\n  post \"/x\" do\n    s = SecretString.new(\"k\")\n    deliver_webhook :crm_out, \"evt\", s\n    text \"ok\"\n  end\nend"),
        ("send_file", "application \"a\" do\n  post \"/x\" do\n    s = SecretString.new(\"k\")\n    send_file s\n  end\nend"),
        ("redirect", "application \"a\" do\n  post \"/x\" do\n    s = SecretString.new(\"k\")\n    redirect s\n  end\nend"),
        ("enqueue_job", "application \"a\" do\n  post \"/x\" do\n    s = SecretString.new(\"k\")\n    enqueue_job :AuditJob, token: s\n    text \"ok\"\n  end\nend"),
        ("perform_later_bare", "application \"a\" do\n  post \"/x\" do\n    s = SecretString.new(\"k\")\n    perform_later :AuditJob, token: s\n    text \"ok\"\n  end\nend"),
        ("perform_later_const", "application \"a\" do\n  post \"/x\" do\n    s = SecretString.new(\"k\")\n    AuditJob.perform_later(token: s)\n    text \"ok\"\n  end\nend"),
        ("perform_later_in", "application \"a\" do\n  post \"/x\" do\n    s = SecretString.new(\"k\")\n    perform_later_in 60, :AuditJob, token: s\n    text \"ok\"\n  end\nend"),
        ("perform_later_at", "application \"a\" do\n  post \"/x\" do\n    s = SecretString.new(\"k\")\n    perform_later_at 1000, :AuditJob, token: s\n    text \"ok\"\n  end\nend"),
        ("deliver_later", "application \"a\" do\n  post \"/x\" do\n    s = SecretString.new(\"k\")\n    UserMailer.deliver_later(:reset, token: s)\n    text \"ok\"\n  end\nend"),
        ("deliver_now", "application \"a\" do\n  post \"/x\" do\n    s = SecretString.new(\"k\")\n    UserMailer.deliver_now(:reset, token: s)\n    text \"ok\"\n  end\nend"),
        ("later_block_capture", "application \"a\" do\n  post \"/x\" do\n    s = SecretString.new(\"k\")\n    later do\n      audit(s)\n    end\n    text \"ok\"\n  end\nend"),
        ("sokuryu_batch_enqueue", "application \"a\" do\n  post \"/x\" do\n    s = SecretString.new(\"k\")\n    SokuryuBatch.enqueue([{ job: :AuditJob, token: s }])\n    text \"ok\"\n  end\nend"),
        ("trax_batch_enqueue", "application \"a\" do\n  post \"/x\" do\n    s = SecretString.new(\"k\")\n    TraxBatch.enqueue([{ job: :AuditJob, token: s }])\n    text \"ok\"\n  end\nend"),
        ("job_body_leak", "application \"a\" do\n  job :SyncJob, args: { user_id: :i64 } do |user_id|\n    s = SecretString.new(\"k\")\n    puts s\n  end\n  get \"/x\" do\n    text \"ok\"\n  end\nend"),
        ("service_body_leak", "application \"a\" do\n  service :IssueToken, output: :string do\n    s = SecretString.new(\"k\")\n    puts s\n  end\n  get \"/x\" do\n    text \"ok\"\n  end\nend"),
        ("sql_db_insert", "application \"a\" do\n  post \"/x\" do\n    s = SecretString.new(\"k\")\n    db.insert_session(token: s)\n    text \"ok\"\n  end\nend"),
        ("model_create", "application \"a\" do\n  post \"/x\" do\n    s = SecretString.new(\"k\")\n    Session.create(token: s)\n    text \"ok\"\n  end\nend"),
        ("model_create_bang", "application \"a\" do\n  post \"/x\" do\n    s = SecretString.new(\"k\")\n    Session.create!(token: s)\n    text \"ok\"\n  end\nend"),
        ("model_update", "application \"a\" do\n  post \"/x\" do\n    s = SecretString.new(\"k\")\n    Session.update(token: s)\n    text \"ok\"\n  end\nend"),
        ("model_insert", "application \"a\" do\n  post \"/x\" do\n    s = SecretString.new(\"k\")\n    Session.insert(token: s)\n    text \"ok\"\n  end\nend"),
        ("model_where", "application \"a\" do\n  post \"/x\" do\n    s = SecretString.new(\"k\")\n    Session.where(token: s)\n    text \"ok\"\n  end\nend"),
        ("model_find_by", "application \"a\" do\n  post \"/x\" do\n    s = SecretString.new(\"k\")\n    Session.find_by(token: s)\n    text \"ok\"\n  end\nend"),
        ("model_find_by_bang", "application \"a\" do\n  post \"/x\" do\n    s = SecretString.new(\"k\")\n    Session.find_by!(token: s)\n    text \"ok\"\n  end\nend"),
        ("ivar_taint", "application \"a\" do\n  post \"/x\" do\n    @sec = SecretString.new(\"k\")\n    text @sec\n  end\nend"),
        ("credentials_dot", "application \"a\" do\n  post \"/x\" do\n    text credentials.api_key\n  end\nend"),
        ("credentials_index", "application \"a\" do\n  post \"/x\" do\n    render json: { k: credentials[:api_key] }\n  end\nend"),
        ("credentials_fetch", "application \"a\" do\n  post \"/x\" do\n    render json: { k: credentials.fetch(\"stripe.api_key\") }\n  end\nend"),
        ("array_local_taint", "application \"a\" do\n  post \"/x\" do\n    s = SecretString.new(\"k\")\n    a = [s]\n    text a\n  end\nend"),
        ("hash_local_taint", "application \"a\" do\n  post \"/x\" do\n    s = SecretString.new(\"k\")\n    h = { k: s }\n    render json: h\n  end\nend"),
        ("string_plus_rhs", "application \"a\" do\n  post \"/x\" do\n    s = SecretString.new(\"k\")\n    x = \"tok=\" + s\n    text x\n  end\nend"),
        ("string_plus_lhs", "application \"a\" do\n  post \"/x\" do\n    s = SecretString.new(\"k\")\n    x = s + \"!\"\n    text x\n  end\nend"),
        ("unless_expr_taint", "application \"a\" do\n  post \"/x\" do\n    s = SecretString.new(\"k\")\n    flag = params[:f]\n    x = unless flag\n      s\n    else\n      \"ok\"\n    end\n    text x\n  end\nend"),
    ];
    for (label, src) in cases {
        assert_secret_leak(label, src);
    }

    let lower_sha = "application \"a\" do\n  post \"/x\" do\n    text crypto.sha256_hex(\"abc\")\n  end\nend";
    let err = AxumDomain.check("lower_sha.rbst", lower_sha).expect_err("lowercase crypto.sha256_hex must fail");
    assert!(err.diagnostics.iter().any(|d| d.code.as_deref() == Some("E-AXUM-CRYPTO")));
}

#[test]
fn sha256_hex_usage_gating_reflection_and_tier0_lowering() {
    let plain_src = r#"
application "plain_no_sha", version: "0.1.0" do
  set :rust, :none
  get "/health" do
    text "ok"
  end
end
"#;
    let plain_files = emit_files(&compile("plain.rbst", plain_src).unwrap());
    assert!(!plain_files["Cargo.toml"].contains("sha2"));
    assert!(!plain_files.contains_key("src/secret_rt.rs"));

    let sha_only_src = r#"
application "sha_only", version: "0.1.0" do
  set :rust, :none
  post "/digest" do
    d = Crypto.sha256_hex("abc")
    render json: { digest: d }
  end
end
"#;
    let sha_ir = compile("sha_only.rbst", sha_only_src).unwrap();
    let sha_files = emit_files(&sha_ir);
    assert!(sha_files.contains_key("src/secret_rt.rs"));
    assert!(sha_files["src/secret_rt.rs"].contains("pub fn sha256_hex("));
    assert!(!sha_files["src/secret_rt.rs"].contains("pub fn ct_eq("));
    assert!(!sha_files["src/secret_rt.rs"].contains("R2rSecretString"));
    assert!(sha_files["Cargo.toml"].contains("sha2 ="));
    assert!(!sha_files["Cargo.toml"].contains("hex ="));
    assert!(!sha_files["Cargo.toml"].contains("subtle ="));
    assert!(!sha_files["Cargo.toml"].contains("zeroize ="));

    let table = build_reflection(&sha_ir);
    let ep = table.entrypoints.iter().find(|e| e.name == "POST /digest").unwrap();
    assert!(ep.effects.contains(&Effect::Crypto));

    let lowered = lower_to_ir(Path::new("sha_only.rbst"), sha_only_src).expect("Tier-0 r2r-ir lowering must succeed");
    assert!(!lowered.module.functions.is_empty());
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
fn compiled_sha256_hex_web_and_sql_oracle_verifies_nist_vector() {
    let web_src = r#"
application "ct4c_sha_web", version: "0.1.0" do
  set :rust, :none
  post "/hash" do
    sec = SecretString.new("abc")
    sb = SecretBytes.new("abc")
    d_sec = Crypto.sha256_hex(sec)
    d_bytes = Crypto.sha256_hex(sb)
    d_str = Crypto.sha256_hex("abc")
    d_param = Crypto.sha256_hex(params[:tok])
    render json: { sec: d_sec, bytes: d_bytes, lit: d_str, param: d_param }
  end
end
"#;
    let web_ir = compile("ct4c_sha_web.rbst", web_src).unwrap();
    let web_files = emit_files(&web_ir);
    assert!(web_files["src/secret_rt.rs"].contains("pub fn sha256_hex("));
    run_emitted_tests("sha_web", web_files, SHA_WEB_ORACLE, "ct4c_sha256_web_oracle");

    let sql_src = r#"
application "ct4c_sha_sql", version: "0.1.0" do
  set :rust, :none
  database :sqlite, path: ":memory:"
  table :sessions do
    column :id, :i64, primary_key: true
    column :token_hash, :string, null: false
  end
  execute :insert_session, args: { token_hash: :string }, sql: "INSERT INTO sessions (token_hash) VALUES (:token_hash)"
  query :count_session, args: { token_hash: :string }, returns: :i64, sql: "SELECT COUNT(*) FROM sessions WHERE token_hash = :token_hash"
  params :SessionParams do
    field :tok, :string, in: :json
  end
  post "/sessions", params: :SessionParams do
    sec = SecretString.new(params[:tok])
    digest = Crypto.sha256_hex(sec)
    db.insert_session(token_hash: digest)
    cnt = db.count_session(token_hash: digest)
    render json: { digest: digest, count: cnt }
  end
end
"#;
    let sql_ir = compile("ct4c_sha_sql.rbst", sql_src).unwrap();
    let sql_files = emit_files(&sql_ir);
    assert_eq!(NIST_ABC_SHA256.len(), 64);
    run_emitted_tests("sha_sql", sql_files, SHA_SQL_ORACLE, "ct4c_sha256_sql_oracle");
}

#[test]
fn helper_sha256_hex_and_cable_current_user_compile_and_run() {
    let src = r#"
application "ct4c_cable_cur", version: "0.1.0" do
  set :rust, :none
  database :sqlite, path: ":memory:"
  table :users do
    column :id, :i64, primary_key: true
    column :name, :string, null: false
  end
  table :sessions do
    column :id, :i64, primary_key: true
    column :user_id, :i64, null: false
    column :token, :string, null: false
  end
  record :UserRow do
    field :id, :i64
    field :name, :string
  end
  query :user_for_session, args: { token: :string }, returns: :UserRow?, sql: "SELECT u.id, u.name FROM users u JOIN sessions s ON s.user_id = u.id WHERE s.token = :token LIMIT 1"
  helper :tok_hash, args: [:string], returns: :string do |s|
    Crypto.sha256_hex(s)
  end
  controller do
    current :user, returns: :UserRow? do
      token = cookie(:session_token)
      token.nil? ? nil : user_for_session(token: tok_hash(token))
    end
  end
  cable "/cable", authenticate_with: :user do
    channel "RoomChannel" do
      stream_from do
        "room:1"
      end
    end
  end
  get "/health" do
    text tok_hash("abc")
  end
end
"#;
    let ir = compile("ct4c_cable_cur.rbst", src).unwrap();
    let files = emit_files(&ir);
    assert!(files["src/helpers.rs"].contains("fn r2r_crypto_sha256_hex"), "helpers.rs missing sha256 adapter:\n{}", files["src/helpers.rs"]);
    assert!(files["src/cable.rs"].contains("crate::helpers::tok_hash"), "cable.rs must lower current :user via helper:\n{}", files["src/cable.rs"]);
    run_emitted_tests("cable_cur", files, CABLE_CUR_ORACLE, "ct4c_helper_and_cable_current_oracle");
}

const SHA_WEB_ORACLE: &str = r#"
#[cfg(test)]
mod ct4c_sha_web_tests {
    use super::*;
    use std::io::{Read, Write};

    async fn http_post(addr: std::net::SocketAddr, path: &str) -> (u16, String) {
        let path = path.to_string();
        tokio::task::spawn_blocking(move || {
            let mut stream = std::net::TcpStream::connect(addr).unwrap();
            let req = format!("POST {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\nContent-Length: 0\r\n\r\n");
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
    async fn ct4c_sha256_web_oracle() {
        let want = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
        assert_eq!(crate::secret_rt::sha256_hex(b"abc"), want);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let app = routes::router();
        tokio::spawn(async move { let _ = axum::serve(listener, app).await; });
        let (st, body) = http_post(addr, "/hash?tok=abc").await;
        assert_eq!(st, 200);
        let v: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(v["sec"], want);
        assert_eq!(v["bytes"], want);
        assert_eq!(v["lit"], want);
        assert_eq!(v["param"], want);
    }
}
"#;

const SHA_SQL_ORACLE: &str = r##"
#[cfg(test)]
mod ct4c_sha_sql_tests {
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
    async fn ct4c_sha256_sql_oracle() {
        let want = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
        let mut db_handle = db::open_db().await.unwrap();
        db::run_migrations(&mut db_handle).await.unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let app = routes::router(std::sync::Arc::new(db_handle));
        tokio::spawn(async move { let _ = axum::serve(listener, app).await; });
        let (st, body) = http_post_json(addr, "/sessions", r#"{"tok":"abc"}"#).await;
        assert_eq!(st, 200);
        let v: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(v["digest"], want);
        assert_eq!(v["count"], 1);
    }
}
"##;

const CABLE_CUR_ORACLE: &str = r##"
#[cfg(test)]
mod ct4c_cable_cur_tests {
    use super::*;

    #[tokio::test]
    async fn ct4c_helper_and_cable_current_oracle() {
        let want = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
        assert_eq!(helpers::tok_hash("abc"), want);
    }
}
"##;

#[test]
fn receiver_methods_block_params_before_action_ivars_and_unannotated_helpers_enforce_taint() {
    let leak_cases: &[(&str, &str)] = &[
        ("strip_sink", "application \"a\" do\n  post \"/x\" do\n    s = SecretString.new(\"k\")\n    text s.strip\n  end\nend"),
        ("downcase_local", "application \"a\" do\n  post \"/x\" do\n    s = SecretString.new(\"k\")\n    x = s.downcase\n    puts x\n    text \"ok\"\n  end\nend"),
        ("slice_json", "application \"a\" do\n  post \"/x\" do\n    s = SecretString.new(\"k\")\n    render json: { p: s.slice(0, 2) }\n  end\nend"),
        ("bytes_each_block", "application \"a\" do\n  post \"/x\" do\n    s = SecretBytes.new(\"k\")\n    s.bytes.each { |b| puts b }\n    text \"ok\"\n  end\nend"),
        ("array_each_block", "application \"a\" do\n  post \"/x\" do\n    s = SecretString.new(\"k\")\n    [s].each { |x| text x }\n    text \"ok\"\n  end\nend"),
        ("before_action_ivar_with_after_filter", "application \"a\" do\n  controller :Hooks do\n    before_action :load_sec\n    after_action :audit\n    def load_sec\n      @sec = SecretString.new(\"k\")\n    end\n    def audit\n      puts \"done\"\n    end\n    def show\n      text @sec\n    end\n  end\n  get \"/hooks\", controller: :Hooks, action: :show\nend"),
        ("before_action_ivar_leaked_in_after_action", "application \"a\" do\n  controller :Hooks do\n    before_action :load_sec\n    after_action :audit\n    def load_sec\n      @sec = SecretString.new(\"k\")\n    end\n    def audit\n      puts @sec\n    end\n    def show\n      text \"ok\"\n    end\n  end\n  get \"/hooks\", controller: :Hooks, action: :show\nend"),
        ("unannotated_helper_secret_setting", "application \"a\" do\n  secret :api_key, env: \"API_KEY\"\n  helper :fetch_key, args: [], returns: :string do\n    setting(:api_key)\n  end\n  get \"/x\" do\n    text fetch_key()\n  end\nend"),
        ("unannotated_helper_strip_secret", "application \"a\" do\n  helper :clean_sec, args: [:secret_string], returns: :string do |s|\n    s.strip\n  end\n  post \"/x\" do\n    s = SecretString.new(\"k\")\n    text clean_sec(s)\n  end\nend"),
        ("helper_param_flows_to_return", "application \"a\" do\n  helper :id_fn, args: [:string], returns: :string do |x|\n    x\n  end\n  post \"/x\" do\n    s = SecretString.new(\"k\")\n    text id_fn(s)\n  end\nend"),
    ];
    for (label, src) in leak_cases {
        assert_secret_leak(label, src);
    }

    let safe_src = r##"
application "safe_helpers_and_predicates", version: "0.1.0" do
  set :rust, :none
  helper :session_token_digest, args: [:string], returns: :string do |raw|
    raw.empty? ? "" : Crypto.sha256_hex(raw)
  end
  post "/check" do
    s = SecretString.new("abc")
    d = session_token_digest(params[:tok].to_s)
    ok = !s.nil? && !s.empty? && s.present? && !s.blank? && s.length > 0 && Crypto.ct_eq(s, params[:tok])
    render json: { digest: d, hash: Crypto.sha256_hex(s), ok: ok }
  end
end
"##;
    AxumDomain.check("safe.rbst", safe_src).expect("safe predicates and session_token_digest must pass");
}
