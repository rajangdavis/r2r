//! Stage 2 Layer 1-4 password guardrail negative/positive tests and `--locked --offline` E2E oracle.

use crate::common;
use r2r_axum::{compile, emit, AxumDomain};
use r2r_core::Domain;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};

static SEQ: AtomicUsize = AtomicUsize::new(0);

fn make_temp_dir(tag: &str) -> PathBuf {
    let n = SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("r2r_pw_guardrail_{tag}_{}_{n}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn assert_code(label: &str, code: &str, src: &str) {
    let err = AxumDomain.check("pw_test.rbst", src).expect_err(label);
    let hit = err.diagnostics.iter().any(|d| d.code.as_deref() == Some(code));
    assert!(hit, "{label}: expected {code}, got: {err}");
}

fn assert_ok(label: &str, src: &str) {
    AxumDomain.check("pw_ok.rbst", src).unwrap_or_else(|e| panic!("{label}: expected ok, got: {e}"));
}

fn wrap_user_route(extra_decls: &str, body: &str) -> String {
    format!(r##"
application "pw_guard_test", version: "0.1.0" do
  set :rust, :none
  database :sqlite, path: ":memory:"
  table :users do
    column :id, :bigint, primary_key: true
    column :email, :string, null: false
    column :password_digest, :string, null: false, default: ""
  end
  table :audit_logs do
    column :id, :bigint, primary_key: true
    column :msg, :string, null: false
  end
  model :User, table: :users do
    has_secure_password validations: false
  end
  model :AuditLog, table: :audit_logs do end
  job :NotifyJob do
    perform do
      puts "ok"
    end
  end
{extra_decls}
  post "/test" do
{body}
    text "ok"
  end
end
"##)
}

#[test]
fn layer1_plaintext_password_col_rejected_and_encrypts_allowed() {
    let bad = r##"
application "l1_bad", version: "0.1.0" do
  database :sqlite, path: ":memory:"
  table :users do
    column :id, :bigint, primary_key: true
    column :password, :string, null: false
  end
  model :User, table: :users do end
end
"##;
    assert_code("layer1_plaintext_col", "E-PASSWORD-PLAINTEXT-COL", bad);

    let ok = r##"
application "l1_ok", version: "0.1.0" do
  database :sqlite, path: ":memory:"
  table :mail_configs do
    column :id, :bigint, primary_key: true
    column :smtp_password, :string, null: false
  end
  model :MailConfig, table: :mail_configs do
    encrypts :smtp_password
  end
end
"##;
    assert_ok("layer1_encrypts_outbound_cred", ok);
}

#[test]
fn layer2_password_param_auto_taint_sinks_and_safe_consumers() {
    let leak_cases = [
        ("puts_pw", "    puts params[:password]"),
        ("logger_pw", "    logger.info(params[:password])"),
        ("render_text_pw", "    render text: params[:password]"),
        ("text_pw", "    text params[:password]"),
        ("render_json_pw", "    render json: { pw: params[:password] }"),
        ("redirect_pw", "    redirect_to params[:password]"),
        ("cookie_pw", "    cookies[:pw] = params[:password]"),
        ("session_pw", "    session[:pw] = params[:password]"),
        ("flash_pw", "    flash[:notice] = params[:password]"),
        ("job_pw", "    NotifyJob.perform_later(pw: params[:password])"),
        ("later_capture_pw", "    pw = params[:password]\n    later { puts pw }"),
        ("model_write_pw", "    AuditLog.insert!(msg: params[:password])"),
        ("interp_pw", "    text \"pw=#{params[:password]}\""),
        ("to_s_outside_hash", "    x = params[:password].to_s\n    puts x"),
        ("eq_compare_pw", "    if params[:password] == \"admin\"\n      text \"no\"\n    end"),
        ("secret_string_wrap_leak", "    s = SecretString.new(params[:password])\n    puts s"),
        ("attrs_pw_leak", "    attrs = params\n    puts attrs[:password]"),
        ("new_password_leak", "    puts params[:new_password]"),
        ("current_password_leak", "    puts params[:current_password]"),
        ("password_confirmation_leak", "    puts params[:password_confirmation]"),
        ("fetch_pw_leak", "    puts params.fetch(:password, \"\")"),
        ("dig_pw_leak", "    puts params.dig(:user, :password)"),
    ];
    for (label, body) in leak_cases {
        assert_code(label, "E-SECRET-LEAK", &wrap_user_route("", body));
    }

    let safe_body = r#"
    attrs = params
    pw = params[:password]
    if pw.nil? || pw.blank?
      text "empty"
    end
    if pw.present? && pw.length > 3
      d1 = hash_password(pw)
      d2 = hash_password(attrs[:password].to_s)
      d3 = password_hash(params[:new_password].to_s)
      _v1 = password_verify(pw, d3)
      _v2 = password_verify(attrs[:password].to_s, d3)
      _eq = Crypto.ct_eq(pw, params[:password_confirmation])
      _u1 = authenticate_user_by(email: params[:email], password: pw)
      _u2 = User.authenticate_by(email: params[:email], password: pw)
      User.insert!(email: params[:email], password_digest: d1)
      User.insert!(email: params[:email], password_digest: d2)
      text params[:email]
      text params[:password_digest]
      text params[:password_reset_token]
    end
"#;
    assert_ok("layer2_safe_consumers_and_metadata_params", &wrap_user_route("", safe_body));
}

#[test]
fn layer3a_password_digest_write_provenance_enforcement() {
    let bad_cases = [
        ("create_raw", "", "    repo.create!(email: \"a@b.c\", password_digest: \"raw\")"),
        ("insert_raw", "", "    User.insert!(email: \"a@b.c\", password_digest: \"raw\")"),
        ("update_raw", "", "    u = User.find(1).track\n    u.update!(password_digest: \"raw\")"),
        ("update_all_raw", "", "    User.where(id: 1).update_all(password_digest: \"raw\")"),
        ("upsert_all_raw", "", "    User.upsert_all([{ email: \"a@b.c\", password_digest: \"raw\" }])"),
        ("setter_raw", "", "    u = User.find(1).track\n    u.password_digest = \"raw\""),
        ("raw_pw_param_into_digest", "", "    User.insert!(email: \"a@b.c\", password_digest: params[:password])"),
        ("sha256_into_digest", "", "    User.insert!(email: \"a@b.c\", password_digest: Crypto.sha256_hex(\"raw\"))"),
        ("ternary_partial_branch", "", "    h = params[:email].blank? ? hash_password(params[:password]) : \"raw\"\n    User.insert!(email: \"a@b.c\", password_digest: h)"),
        ("if_else_partial_branch", "", "    if params[:email].blank?\n      h = hash_password(params[:password])\n    else\n      h = \"raw\"\n    end\n    User.insert!(email: \"a@b.c\", password_digest: h)"),
        (
            "sql_hardcoded_insert_literal",
            "  execute :bad_ins, sql: \"INSERT INTO users (email, password_digest) VALUES ('a@b.c', 'raw')\"",
            "    db.bad_ins()",
        ),
        (
            "sql_hardcoded_update_literal_with_comment",
            "  execute :bad_upd, args: { id: :i64 }, sql: \"UPDATE users SET /* comment */ password_digest = 'raw' WHERE id = :id\"",
            "    db.bad_upd(id: 1)",
        ),
        (
            "sql_bind_raw_literal",
            "  execute :set_pw, args: { id: :i64, pw: :string }, sql: \"UPDATE users SET password_digest = :pw WHERE id = :id\"",
            "    db.set_pw(id: 1, pw: \"raw\")",
        ),
        (
            "sql_bind_raw_password_param",
            "  execute :set_pw, args: { id: :i64, pw: :string }, sql: \"UPDATE users SET password_digest = :pw WHERE id = :id\"",
            "    db.set_pw(id: 1, pw: params[:password])",
        ),
        (
            "sql_bind_missing_arg",
            "  execute :set_pw, args: { id: :i64, pw: :string }, sql: \"UPDATE users SET password_digest = :pw WHERE id = :id\"",
            "    db.set_pw(id: 1)",
        ),
        ("sql_insert_omitted_col_list", "  execute :bad_pos_ins, sql: \"INSERT INTO users VALUES (1, 'a@b.c', 'raw')\"", "    db.bad_pos_ins()"),
        ("sql_replace_into_raw", "  execute :bad_rep, sql: \"REPLACE INTO users (email, password_digest) VALUES ('a@b.c', 'raw')\"", "    db.bad_rep()"),
        ("sql_insert_select_raw", "  execute :bad_ins_sel, sql: \"INSERT INTO users (email, password_digest) SELECT 'a@b.c', 'raw'\"", "    db.bad_ins_sel()"),
        ("sql_with_cte_update_raw", "  execute :bad_cte, sql: \"WITH t AS (SELECT 1) UPDATE users SET password_digest = 'raw'\"", "    db.bad_cte()"),
        ("sql_double_quoted_self_name_in_values", "  execute :bad_dq, sql: \"INSERT INTO users (email, password_digest) VALUES ('a@b.c', \\\"password_digest\\\")\"", "    db.bad_dq()"),
        ("update_all_raw_sql_string", "", "    repo.update_all(\"password_digest = 'raw'\")"),
        ("splat_hash_bypass", "", "    h = { password_digest: \"raw\" }\n    u = User.find(1).track\n    u.update!(email: \"a@b.c\", **h)"),
        ("begin_rescue_pw_hash_bypass", "", "    h = \"raw\"\n    begin\n      puts \"ok\"\n    rescue\n      h = hash_password(\"x\")\n    end\n    User.insert!(email: \"a@b.c\", password_digest: h)"),
        ("multi_write_overwrite_bypass", "", "    h = hash_password(\"x\")\n    h, _y = \"raw\", \"y\"\n    User.insert!(email: \"a@b.c\", password_digest: h)"),
        ("helper_case_early_return_bypass", "  helper :sneaky_pw, args: [], returns: :string do\n    case 1\n    when 1\n      return \"raw\"\n    end\n    hash_password(\"x\")\n  end", "    User.insert!(email: \"a@b.c\", password_digest: sneaky_pw())"),
    ];
    for (label, extra, body) in bad_cases {
        assert_code(label, "E-PASSWORD-UNHASHED-WRITE", &wrap_user_route(extra, body));
    }

    let custom_col_bad = r##"
application "custom_pw_col", version: "0.1.0" do
  database :sqlite, path: ":memory:"
  table :users do
    column :id, :bigint, primary_key: true
    column :email, :string, null: false
    column :auth_secret_digest, :string, null: false, default: ""
  end
  model :User, table: :users do
    has_secure_password validations: false, column: :auth_secret_digest
  end
  post "/bad" do
    User.insert!(email: "a@b.c", auth_secret_digest: "raw")
    text "ok"
  end
end
"##;
    assert_code("custom_secure_password_col_raw", "E-PASSWORD-UNHASHED-WRITE", custom_col_bad);

    let custom_setter_bad = custom_col_bad.replace(
        "User.insert!(email: \"a@b.c\", auth_secret_digest: \"raw\")",
        "u = User.find(1).track\n    u.auth_secret_digest = \"raw\"",
    );
    assert_code("custom_secure_password_setter_raw", "E-PASSWORD-UNHASHED-WRITE", &custom_setter_bad);

    let ok_src = r##"
application "pw_l3_ok", version: "0.1.0" do
  set :rust, :none
  database :sqlite, path: ":memory:"
  table :users do
    column :id, :bigint, primary_key: true
    column :email, :string, null: false
    column :password_digest, :string, null: false, default: ""
    column :created_at, :bigint, null: false, default: 0
  end
  model :User, table: :users do
    has_secure_password validations: false
  end
  helper :empty_digest_inner, args: [], returns: :string do
    ""
  end
  helper :empty_digest, args: [], returns: :string do
    empty_digest_inner()
  end
  execute :insert_user,
    args: { email: :string, password_hash: :string },
    sql: "INSERT INTO users (email, password_digest, created_at) VALUES (:email, :password_hash, strftime('%s', 'now'))"
  execute :clear_pw,
    args: { id: :i64 },
    sql: "UPDATE users SET password_digest = '' WHERE id = :id"
  post "/campfire_update" do
    new_password = params[:new_password]
    hashed = new_password.blank? ? "" : hash_password(new_password.to_s)
    u = User.find(1).track
    u.update!(password_digest: hashed)
    demo_hash = password_hash("demo")
    db.insert_user(email: "demo@example.com", password_hash: demo_hash)
    User.insert!(email: "h@example.com", password_digest: empty_digest())
    db.clear_pw(id: 1)
    bc1 = bcrypt_hash(params[:password].to_s)
    bc2 = Bcrypt.hash(params[:password])
    User.insert!(email: "bc1@example.com", password_digest: bc1)
    User.insert!(email: "bc2@example.com", password_digest: bc2)
    text "ok"
  end
end
"##;
    assert_ok("layer3a_valid_campfire_and_forum_patterns", ok_src);
}

#[test]
fn layer4_fast_hash_misuse_ban_and_digests_rejection() {
    let digests_pw = r##"
application "l4_digests_pw", version: "0.1.0" do
  database :sqlite, path: ":memory:"
  table :users do
    column :id, :bigint, primary_key: true
    column :password, :string, null: false
  end
  model :User, table: :users do
    encrypts :password
    digests :password
  end
end
"##;
    assert_code("layer4a_digests_password", "E-PASSWORD-WEAK-HASH", digests_pw);

    let digests_pd = r##"
application "l4_digests_pd", version: "0.1.0" do
  database :sqlite, path: ":memory:"
  table :users do
    column :id, :bigint, primary_key: true
    column :password_digest, :string, null: false
  end
  model :User, table: :users do
    digests :password_digest
  end
end
"##;
    assert_code("layer4a_digests_password_digest", "E-PASSWORD-WEAK-HASH", digests_pd);

    let wrap_sess = |body: &str| format!(r##"
application "l4_fast_hash", version: "0.1.0" do
  database :sqlite, path: ":memory:"
  table :sessions do
    column :id, :bigint, primary_key: true
    column :token, :string, null: false
  end
  model :Session, table: :sessions do
    digests :token
  end
  post "/fast" do
{body}
    text "ok"
  end
end
"##);

    let weak_cases = [
        ("crypto_sha256_hex_pw", "    _h = Crypto.sha256_hex(params[:password])"),
        ("crypto_sha256_hex_pw_to_s", "    _h = Crypto.sha256_hex(params[:password].to_s)"),
        ("crypto_sha256_hex_secret_pw", "    _h = Crypto.sha256_hex(SecretString.new(params[:password]))"),
        ("digest_sha256_pw", "    _h = Digest::SHA256.hexdigest(params[:password])"),
        ("digest_md5_pw", "    _h = Digest::MD5.hexdigest(params[:password])"),
        ("digest_sha1_pw", "    _h = Digest::SHA1.hexdigest(params[:password])"),
        ("digests_col_create_pw", "    Session.insert!(token: params[:password])"),
        ("digests_col_find_by_pw", "    Session.find_by(token: params[:password])"),
        ("digests_col_setter_pw", "    s = Session.find(1).track\n    s.token = params[:password]"),
    ];
    for (label, body) in weak_cases {
        assert_code(label, "E-PASSWORD-WEAK-HASH", &wrap_sess(body));
    }

    assert_ok("layer4_non_password_sha256_allowed", &wrap_sess("    _h = Crypto.sha256_hex(params[:session_token])"));
}

const ORACLE_APP: &str = r##"
application "pw_guardrail_oracle", version: "0.1.0" do
  set :rust, :none
  use_layer :method_override
  auth do
    scope :read, bit: 0
  end
  database :sqlite, path: ":memory:"

  table :users do
    column :id, :bigint, primary_key: true
    column :email, :string, null: false
    column :password_digest, :string, null: false, default: ""
  end

  model :User, table: :users do
    has_secure_password validations: false
  end

  params :AuthParams do
    field :email, :string, in: :json
    field :password, :string, in: :json
  end

  params :PhcParams do
    field :password, :string, in: :json
  end

  params :ResetPwParams do
    field :email, :string, in: :json
    field :password, :string, in: :json
    field :password_confirmation, :string, in: :json, optional: true
    field :has_password, :bool, in: :json
  end

  params :SplitJsonPwParams do
    field :step, :string, in: :query
    field :new_password, :string, in: :json
    field :label, :string, in: :json
  end

  params :SearchParams do
    field :q, :string, in: :query
    field :has_password, :bool, in: :query
  end

  post "/signup", params: :AuthParams do
    digest = hash_password(params[:password].to_s)
    id = User.insert!(email: params[:email], password_digest: digest, returning: :id)
    render json: { id: id }
  end

  post "/login", params: :AuthParams do
    u = authenticate_user_by(email: params[:email], password: params[:password])
    if u
      render json: { id: u.id, email: u.email }
    else
      render json: { error: "unauthorized" }, status: 401
    end
  end

  post "/login_model", params: :AuthParams do
    u = User.authenticate_by(email: params[:email], password: params[:password])
    if u
      render json: { id: u.id, email: u.email }
    else
      render json: { error: "unauthorized" }, status: 401
    end
  end

  post "/verify_phc", params: :PhcParams do
    phc = password_hash(params[:password])
    ok = password_verify(params[:password], phc)
    bad = password_verify("wrong-pass", phc)
    empty_both = password_verify("", "")
    empty_hash = password_verify("secret", "")
    bc = bcrypt_hash(params[:password])
    bc_ok = bcrypt_verify(params[:password], bc)
    bc_bad = bcrypt_verify("wrong-pass", bc)
    bc_empty_both = bcrypt_verify("", "")
    bc_empty_hash = bcrypt_verify("secret", "")
    render json: { ok: ok, bad: bad, empty_both: empty_both, empty_hash: empty_hash, bc_ok: bc_ok, bc_bad: bc_bad, bc_empty_both: bc_empty_both, bc_empty_hash: bc_empty_hash }
  end
end
"##;

const ORACLE_TESTS: &str = r##"
#[cfg(test)]
mod pw_guardrail_oracle {
    use super::*;
    use axum::http::{header, Method, Request, StatusCode};
    use std::sync::Arc;
    use tower::ServiceExt as _;

    async fn post_json(app: &axum::Router, uri: &str, body: serde_json::Value) -> (StatusCode, serde_json::Value) {
        let req = Request::builder()
            .method(Method::POST)
            .uri(uri)
            .header(header::CONTENT_TYPE, "application/json")
            .body(axum::body::Body::from(body.to_string()))
            .unwrap();
        let res = app.clone().oneshot(req).await.unwrap();
        let st = res.status();
        let bytes = axum::body::to_bytes(res.into_body(), 1024 * 1024).await.unwrap();
        let v: serde_json::Value = serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null);
        (st, v)
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn e2e_signup_login_phc_empty_sentinel_and_debug_redaction() {
        let mut handle = db::open_db().await.unwrap();
        db::run_migrations(&mut handle).await.unwrap();
        db::prepare_all_queries(&mut handle).await.unwrap();
        let db = Arc::new(handle);
        let app = routes::router(db.clone());

        let (st, created) = post_json(&app, "/signup", serde_json::json!({
            "email": "alice@example.com",
            "password": "correct-horse-battery"
        })).await;
        assert_eq!(st, StatusCode::OK, "signup failed: {created}");
        let uid = created["id"].as_i64().unwrap();

        let stored_digest: String = db.with_tx(|c| {
            c.query_row("SELECT password_digest FROM users WHERE id = ?1", (uid,), |r| r.get(0))
                .map_err(|e| e.to_string())
        }).unwrap();
        assert!(stored_digest.starts_with("$2"), "stored digest must be bcrypt hash, got: {stored_digest}");
        assert_ne!(stored_digest, "correct-horse-battery");

        let (st, ok) = post_json(&app, "/login", serde_json::json!({
            "email": "alice@example.com",
            "password": "correct-horse-battery"
        })).await;
        assert_eq!(st, StatusCode::OK, "login failed: {ok}");
        assert_eq!(ok["id"], uid);

        let (st, _) = post_json(&app, "/login", serde_json::json!({
            "email": "alice@example.com",
            "password": "wrong-password"
        })).await;
        assert_eq!(st, StatusCode::UNAUTHORIZED);

        let (st, ok_m) = post_json(&app, "/login_model", serde_json::json!({
            "email": "alice@example.com",
            "password": "correct-horse-battery"
        })).await;
        assert_eq!(st, StatusCode::OK, "login_model failed: {ok_m}");
        assert_eq!(ok_m["id"], uid);

        let (st, _) = post_json(&app, "/login_model", serde_json::json!({
            "email": "alice@example.com",
            "password": "nope"
        })).await;
        assert_eq!(st, StatusCode::UNAUTHORIZED);

        let (st, phc) = post_json(&app, "/verify_phc", serde_json::json!({
            "password": "argon2-secret-pass"
        })).await;
        assert_eq!(st, StatusCode::OK, "verify_phc failed: {phc}");
        assert_eq!(phc["ok"], true);
        assert_eq!(phc["bad"], false);
        assert_eq!(phc["empty_both"], false);
        assert_eq!(phc["empty_hash"], false);
        assert_eq!(phc["bc_ok"], true);
        assert_eq!(phc["bc_bad"], false);
        assert_eq!(phc["bc_empty_both"], false);
        assert_eq!(phc["bc_empty_hash"], false);

        let user = db::User { id: uid, email: "alice@example.com".to_string(), password_digest: stored_digest.clone() };
        let dbg = format!("{user:?}");
        assert!(dbg.contains("[REDACTED]"), "User Debug must redact password_digest: {dbg}");
        assert!(!dbg.contains(&stored_digest), "User Debug leaked password_digest: {dbg}");

        let rp = routes::ResetPwParams {
            email: "bob@example.com".to_string(),
            password: "top-secret-password-123".to_string(),
            password_confirmation: Some("top-secret-confirm-456".to_string()),
            has_password: true,
        };
        for rendered in [format!("{rp:?}"), format!("{rp:#?}")] {
            assert!(rendered.contains("[REDACTED]"), "Params Debug must redact: {rendered}");
            assert!(rendered.contains("bob@example.com"), "Params Debug must show email: {rendered}");
            assert!(rendered.contains("has_password: true"), "Params Debug must show has_password: {rendered}");
            assert!(!rendered.contains("top-secret-password-123"), "Params Debug leaked password: {rendered}");
            assert!(!rendered.contains("top-secret-confirm-456"), "Params Debug leaked confirmation: {rendered}");
        }
        let sp = routes::__JsonSplitJsonPwParams { new_password: "split-pw-secret".to_string(), label: "acct".to_string() };
        for rendered in [format!("{sp:?}"), format!("{sp:#?}")] {
            assert!(rendered.contains("[REDACTED]") && rendered.contains("acct"));
            assert!(!rendered.contains("split-pw-secret"));
        }
    }
}
"##;

#[test]
fn params_debug_redaction_code_emission() {
    let src = r##"
application "params_dbg_emit", version: "0.1.0" do
  params :ResetPwParams do
    field :email, :string, in: :json
    field :password, :string, in: :json
    field :password_confirmation, :string, in: :json, optional: true
    field :has_password, :bool, in: :json
  end
  params :SplitFormPw do
    field :tab, :string, in: :query
    field :password, :string, in: :form
    field :user_name, :string, in: :form
  end
  params :SplitJsonPw do
    field :step, :string, in: :query
    field :new_password, :string, in: :json
    field :label, :string, in: :json
  end
  params :SearchParams do
    field :q, :string, in: :query
    field :has_password, :bool, in: :query
  end
end
"##;
    let ir = compile("params_dbg_emit.rbst", src).unwrap();
    let routes_rs = emit::files(&ir).remove("src/routes.rs").unwrap();
    for (sname, red_f, vis_f) in [("ResetPwParams", "password_confirmation", "email"), ("__FormSplitFormPw", "password", "user_name"), ("__JsonSplitJsonPw", "new_password", "label")] {
        let marker = format!("pub struct {sname} {{");
        let pos = routes_rs.find(&marker).unwrap_or_else(|| panic!("missing {sname}"));
        let hdr = &routes_rs[pos.saturating_sub(120)..pos];
        assert!(!hdr.contains("Debug"), "{sname} must omit Debug derive: {hdr}");
        assert!(routes_rs.contains(&format!("impl std::fmt::Debug for {sname}")));
        assert!(routes_rs.contains(&format!(".field(\"{red_f}\", &\"[REDACTED]\")")));
        assert!(routes_rs.contains(&format!(".field(\"{vis_f}\", &self.{vis_f})")));
    }
    for sname in ["SearchParams", "__QuerySplitFormPw", "__QuerySplitJsonPw"] {
        let marker = format!("pub struct {sname} {{");
        let pos = routes_rs.find(&marker).unwrap_or_else(|| panic!("missing {sname}"));
        let hdr = &routes_rs[pos.saturating_sub(120)..pos];
        assert!(hdr.contains("Debug"), "{sname} must derive Debug: {hdr}");
        assert!(!routes_rs.contains(&format!("impl std::fmt::Debug for {sname}")));
    }
}

#[test]
fn e2e_locked_offline_password_guardrail_oracle() {
    let ir = compile("pw_guardrail_oracle.rbst", ORACLE_APP).expect("oracle compiles cleanly");
    let mut files = emit::files(&ir);
    assert!(files.contains_key("Cargo.lock"), "oracle must emit Cargo.lock");
    files.get_mut("src/main.rs").unwrap().push_str(ORACLE_TESTS);

    let dir = make_temp_dir("oracle");
    for (rel, content) in &files {
        let full = dir.join(rel);
        if let Some(parent) = full.parent() { std::fs::create_dir_all(parent).unwrap(); }
        std::fs::write(full, content).unwrap();
    }
    let target_dir = common::shared_emitted_target_dir();
    let out = common::run_cargo_offline_first(&["test", "--locked"], &dir.join("Cargo.toml"), Some(&target_dir), true);
    let _ = std::fs::remove_dir_all(&dir);
    assert!(
        out.status.success(),
        "pw_guardrail_oracle failed RUSTFLAGS=-Dwarnings cargo test --locked:\nSTDOUT:\n{}\nSTDERR:\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
}
