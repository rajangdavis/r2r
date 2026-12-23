//! Executable-oracle E2E and negative compile-time tests for Wave R2b in `r2r-axum`:
//! `encrypts` (randomized, deterministic, nullable, legacy, key rotation, AAD swap, tamper),
//! `generates_token_for` / `find_by_token_for[!]` / state invalidation / expiry,
//! and `Model.authenticate_by` (`normalizes` + `encrypts` + `DUMMY_BCRYPT_DIGEST` oracle).

use crate::common;

use r2r_axum::{compile, emit};
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};

static SEQ: AtomicUsize = AtomicUsize::new(0);

fn make_temp_dir(tag: &str) -> PathBuf {
    let n = SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("r2r_r2b_axum_{tag}_{}_{n}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn run_live_oracle(tag: &str, dsl_src: &str, rust_tests: &str) {
    let ir = compile(&format!("{tag}.rbst"), dsl_src).expect("R2b app must compile");
    let mut files = emit::files(&ir);
    files.get_mut("src/main.rs").unwrap().push_str(rust_tests);
    let dir = make_temp_dir(tag);
    for (rel, content) in &files {
        let full = dir.join(rel);
        if let Some(parent) = full.parent() {
            std::fs::create_dir_all(parent).unwrap();
        }
        std::fs::write(full, content).unwrap();
    }
    let target_dir = common::shared_emitted_target_dir();
    let out = common::run_cargo_offline_first(&["test", "--locked"], &dir.join("Cargo.toml"), Some(&target_dir), true);
    let _ = std::fs::remove_dir_all(&dir);
    assert!(
        out.status.success(),
        "{tag} emitted crate failed RUSTFLAGS=-Dwarnings cargo test --locked:\nSTDOUT:\n{}\nSTDERR:\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
}

const R2B_ORACLE_APP: &str = r##"
application "r2b_axum_oracle", version: "0.1.0" do
  set :rust, :none
  use_layer :method_override
  database :sqlite, path: ":memory:"
  table :users do
    column :id, :bigint, primary_key: true
    column :email, :string, null: false
    column :ssn, :string, null: false
    column :notes, :string
    column :legacy_bio, :string
    column :password_digest, :string, null: false, default: ""
    column :active, :bool, null: false, default: true
  end

  model :User, table: :users do
    has_secure_password validations: false
    normalizes :email, with: ->(e) { e.strip.downcase }
    encrypts :ssn
    encrypts :notes
    encrypts :legacy_bio, support_unencrypted_data: true
    encrypts :email, deterministic: true, ignore_case: true
    generates_token_for :password_reset, expires_in: 15.minutes do
      password_digest&.last(10)
    end
    generates_token_for :email_confirm
  end

  params :CreateUserParams do
    field :email, :string, in: :json
    field :ssn, :string, in: :json
    field :password, :string, in: :json
  end
  params :NotesParams do
    field :id, :i64, in: :path
    field :notes, :string, in: :json
  end
  params :EmailQuery do
    field :email, :string, in: :query
  end
  params :LoginParams do
    field :email, :string, in: :json
    field :password, :string, in: :json
  end
  params :TokenQuery do
    field :token, :string, in: :query
  end
  params :IdPath do
    field :id, :i64, in: :path
  end

  post "/users", params: :CreateUserParams do
    digest = hash_password(params[:password])
    u = User.new(id: 0, email: params[:email], ssn: params[:ssn], notes: nil, legacy_bio: nil, password_digest: digest, active: true).track
    u.save!
    tok = u.generate_token_for(:password_reset)
    ctok = u.generate_token_for(:email_confirm)
    render json: { id: u.id, email: u.email, ssn: u.ssn, tok: tok, ctok: ctok }
  end

  get "/users/by_email", params: :EmailQuery do
    u = User.find_by(email: params[:email])
    if u
      render json: { id: u.id, email: u.email, ssn: u.ssn }
    else
      render json: { error: "missing" }, status: 404
    end
  end

  get "/users/by_token", params: :TokenQuery do
    u = User.find_by_token_for(:password_reset, params[:token])
    if u
      render json: { found: true, id: u.id, email: u.email }
    else
      render json: { found: false }
    end
  end

  get "/users/by_token_bang", params: :TokenQuery do
    u = User.find_by_token_for!(:password_reset, params[:token])
    render json: { id: u.id, email: u.email }
  end

  get "/users/by_confirm_token", params: :TokenQuery do
    u = User.find_by_token_for(:email_confirm, params[:token])
    render json: { found: !u.nil? }
  end

  get "/users/:id", params: :IdPath do
    u = User.find(params[:id])
    if u
      render json: { id: u.id, email: u.email, ssn: u.ssn, notes: u.notes, legacy_bio: u.legacy_bio }
    else
      render json: { error: "missing" }, status: 404
    end
  end

  post "/users/:id/notes", params: :NotesParams do
    u = User.find_by!(id: params[:id]).track
    u.update!(notes: params[:notes])
    render json: { id: u.id, notes: u.notes }
  end

  post "/users/:id/reset_password", params: :IdPath do
    u = User.find_by!(id: params[:id]).track
    u.update!(password_digest: hash_password("new-secret-pw"))
    render json: { ok: true }
  end

  post "/login", params: :LoginParams do
    u = User.authenticate_by(email: params[:email], password: params[:password])
    if u
      render json: { id: u.id, email: u.email }
    else
      render json: { error: "unauthorized" }, status: 401
    end
  end

  post "/login_active", params: :LoginParams do
    u = User.authenticate_by(email: params[:email], active: true, password: params[:password])
    if u
      render json: { id: u.id, email: u.email }
    else
      render json: { error: "unauthorized" }, status: 401
    end
  end

  post "/login_legacy", params: :LoginParams do
    u = authenticate_user_by(email: params[:email], password: params[:password])
    if u
      render json: { id: u.id, email: u.email }
    else
      render json: { error: "unauthorized" }, status: 401
    end
  end
end
"##;

const R2B_ORACLE_TESTS: &str = r##"
#[cfg(test)]
mod r2b_oracle {
    use super::*;
    use axum::http::{header, Method, Request, StatusCode};
    use std::sync::Arc;
    use tower::ServiceExt as _;

    async fn build_app() -> (Arc<db::DbHandle>, axum::Router) {
        let mut handle = db::open_db().await.unwrap();
        db::run_migrations(&mut handle).await.unwrap();
        db::prepare_all_queries(&mut handle).await.unwrap();
        let db = Arc::new(handle);
        let app = routes::router(db.clone());
        (db, app)
    }

    async fn json_req(
        app: &axum::Router,
        method: Method,
        uri: &str,
        body: Option<serde_json::Value>,
    ) -> (StatusCode, serde_json::Value) {
        let mut b = Request::builder().method(method).uri(uri);
        let req = if let Some(val) = body {
            b = b.header(header::CONTENT_TYPE, "application/json");
            b.body(axum::body::Body::from(val.to_string())).unwrap()
        } else {
            b.body(axum::body::Body::empty()).unwrap()
        };
        let res = app.clone().oneshot(req).await.unwrap();
        let st = res.status();
        let bytes = axum::body::to_bytes(res.into_body(), 1024 * 1024).await.unwrap();
        let v: serde_json::Value = serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null);
        (st, v)
    }

    fn tamper_last_char(s: &str) -> String {
        let mut out = s.to_string();
        let last = out.pop().unwrap();
        out.push(if last == 'A' { 'B' } else { 'A' });
        out
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn r2b_encrypts_tokens_and_authenticate_by_e2e() {
        let old_key = b"0123456789abcdef0123456789abcdef";
        let det_key = b"fedcba9876543210fedcba9876543210";
        let new_key = b"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        db::record_crypto::init_encryption_keys(old_key, Some(det_key), &[]).unwrap();
        std::env::set_var("SECRET_KEY_BASE", "super-secret-signing-key-32-bytes-minimum");

        let dummy_res = bcrypt::verify("any-password", crate::rails_crypto::DUMMY_BCRYPT_DIGEST);
        assert_eq!(dummy_res.expect("DUMMY_BCRYPT_DIGEST must be valid cost-12 hash"), false);

        let (db, app) = build_app().await;

        let (st, u1) = json_req(&app, Method::POST, "/users", Some(serde_json::json!({
            "email": "  Alice@Example.COM ",
            "ssn": "123-45-6789",
            "password": "correct-horse"
        }))).await;
        assert_eq!(st, StatusCode::OK, "u1 create failed: {u1}");
        let u1_id = u1["id"].as_i64().unwrap();
        assert_eq!(u1["email"], "alice@example.com");
        assert_eq!(u1["ssn"], "123-45-6789");
        let tok1 = u1["tok"].as_str().unwrap().to_string();
        let ctok1 = u1["ctok"].as_str().unwrap().to_string();

        let (st, u2) = json_req(&app, Method::POST, "/users", Some(serde_json::json!({
            "email": "alice@example.com",
            "ssn": "123-45-6789",
            "password": "other-pass"
        }))).await;
        assert_eq!(st, StatusCode::OK, "u2 create failed: {u2}");
        let u2_id = u2["id"].as_i64().unwrap();

        let (raw1, raw2) = db.with_tx(|conn| {
            let r1: (String, String, Option<String>) = conn.query_row(
                "SELECT email, ssn, notes FROM users WHERE id = ?1", (u1_id,),
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?))
            ).map_err(|e| e.to_string())?;
            let r2: (String, String, Option<String>) = conn.query_row(
                "SELECT email, ssn, notes FROM users WHERE id = ?1", (u2_id,),
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?))
            ).map_err(|e| e.to_string())?;
            Ok((r1, r2))
        }).unwrap();
        assert!(raw1.1.starts_with("sokuryuenc1:") && !raw1.1.contains("123-45-6789"));
        assert!(raw2.1.starts_with("sokuryuenc1:") && !raw2.1.contains("123-45-6789"));
        assert_ne!(raw1.1, raw2.1, "randomized encrypts must produce distinct ciphertexts");
        assert!(raw1.2.is_none(), "nullable encrypts nil must persist as SQL NULL");
        assert!(raw1.0.starts_with("sokuryuenc1:") && raw1.0 == raw2.0, "deterministic ignore_case encrypts must match");

        let (st, got1) = json_req(&app, Method::GET, &format!("/users/{u1_id}"), None).await;
        assert_eq!(st, StatusCode::OK, "got1: {got1}");
        assert_eq!(got1["ssn"], "123-45-6789");
        assert!(got1["notes"].is_null());

        let (st, upd) = json_req(&app, Method::POST, &format!("/users/{u1_id}/notes"), Some(serde_json::json!({ "notes": "secret" }))).await;
        assert_eq!(st, StatusCode::OK, "upd: {upd}");
        assert_eq!(upd["notes"], "secret");
        let raw_notes: String = db.with_tx(|conn| {
            conn.query_row("SELECT notes FROM users WHERE id = ?1", (u1_id,), |r| r.get(0)).map_err(|e| e.to_string())
        }).unwrap();
        assert!(raw_notes.starts_with("sokuryuenc1:") && raw_notes != "secret");
        let (st, got_n) = json_req(&app, Method::GET, &format!("/users/{u1_id}"), None).await;
        assert_eq!(st, StatusCode::OK, "got_n: {got_n}");
        assert_eq!(got_n["notes"], "secret");

        db.with_tx(|conn| {
            conn.execute("UPDATE users SET legacy_bio = 'plain legacy' WHERE id = ?1", (u1_id,)).map_err(|e| e.to_string())?;
            Ok(())
        }).unwrap();
        let (st, got_leg) = json_req(&app, Method::GET, &format!("/users/{u1_id}"), None).await;
        assert_eq!(st, StatusCode::OK, "got_leg: {got_leg}");
        assert_eq!(got_leg["legacy_bio"], "plain legacy");

        db.with_tx(|conn| {
            let bad = tamper_last_char(&raw1.1);
            conn.execute("UPDATE users SET ssn = ?1 WHERE id = ?2", (&bad, u1_id)).map_err(|e| e.to_string())?;
            Ok(())
        }).unwrap();
        let (st_tamper, _) = json_req(&app, Method::GET, &format!("/users/{u1_id}"), None).await;
        assert_eq!(st_tamper, StatusCode::INTERNAL_SERVER_ERROR, "tampered ciphertext must fail closed");

        db.with_tx(|conn| {
            conn.execute("UPDATE users SET ssn = ?1 WHERE id = ?2", (&raw1.0, u1_id)).map_err(|e| e.to_string())?;
            Ok(())
        }).unwrap();
        let (st_swap, _) = json_req(&app, Method::GET, &format!("/users/{u1_id}"), None).await;
        assert_eq!(st_swap, StatusCode::INTERNAL_SERVER_ERROR, "cross-column AAD swap must fail closed");

        db.with_tx(|conn| {
            conn.execute("UPDATE users SET ssn = ?1 WHERE id = ?2", (&raw1.1, u1_id)).map_err(|e| e.to_string())?;
            Ok(())
        }).unwrap();

        db::record_crypto::init_encryption_keys(new_key, Some(det_key), &[old_key.to_vec()]).unwrap();
        let (st_rot_read, got2) = json_req(&app, Method::GET, &format!("/users/{u2_id}"), None).await;
        assert_eq!(st_rot_read, StatusCode::OK, "key rotation must decrypt old_key row: {got2}");
        assert_eq!(got2["ssn"], "123-45-6789");
        let (st_rot_new, u3) = json_req(&app, Method::POST, "/users", Some(serde_json::json!({
            "email": "bob@example.com",
            "ssn": "999-00-1111",
            "password": "bob-secret"
        }))).await;
        assert_eq!(st_rot_new, StatusCode::OK, "rot_new: {u3}");
        let u3_id = u3["id"].as_i64().unwrap();
        db::record_crypto::init_encryption_keys(old_key, Some(det_key), &[]).unwrap();
        let (st_old_only, _) = json_req(&app, Method::GET, &format!("/users/{u3_id}"), None).await;
        assert_eq!(st_old_only, StatusCode::INTERNAL_SERVER_ERROR, "new row must have encrypted with new_key");
        db::record_crypto::init_encryption_keys(new_key, Some(det_key), &[old_key.to_vec()]).unwrap();

        let (st_by_email, by_em) = json_req(&app, Method::GET, "/users/by_email?email=BOB%40EXAMPLE.COM", None).await;
        assert_eq!(st_by_email, StatusCode::OK, "by_email: {by_em}");
        assert_eq!(by_em["id"], u3_id);

        let (st_auth_ok, auth_ok) = json_req(&app, Method::POST, "/login", Some(serde_json::json!({
            "email": "  BOB@EXAMPLE.COM  ",
            "password": "bob-secret"
        }))).await;
        assert_eq!(st_auth_ok, StatusCode::OK, "auth_ok: {auth_ok}");
        assert_eq!(auth_ok["id"], u3_id);

        let (st_auth_act, auth_act) = json_req(&app, Method::POST, "/login_active", Some(serde_json::json!({
            "email": "  BOB@EXAMPLE.COM  ",
            "password": "bob-secret"
        }))).await;
        assert_eq!(st_auth_act, StatusCode::OK, "auth_act: {auth_act}");
        assert_eq!(auth_act["id"], u3_id);

        let (st_auth_leg, auth_leg) = json_req(&app, Method::POST, "/login_legacy", Some(serde_json::json!({
            "email": "  BOB@EXAMPLE.COM  ",
            "password": "bob-secret"
        }))).await;
        assert_eq!(st_auth_leg, StatusCode::OK, "auth_leg: {auth_leg}");
        assert_eq!(auth_leg["id"], u3_id);

        let (st_bad_pw, _) = json_req(&app, Method::POST, "/login", Some(serde_json::json!({
            "email": "bob@example.com",
            "password": "wrong-pw"
        }))).await;
        assert_eq!(st_bad_pw, StatusCode::UNAUTHORIZED);

        let (st_bad_em, _) = json_req(&app, Method::POST, "/login", Some(serde_json::json!({
            "email": "nobody@example.com",
            "password": "bob-secret"
        }))).await;
        assert_eq!(st_bad_em, StatusCode::UNAUTHORIZED);

        let (st_tok, tok_res) = json_req(&app, Method::GET, &format!("/users/by_token?token={tok1}"), None).await;
        assert_eq!(st_tok, StatusCode::OK, "tok: {tok_res}");
        assert_eq!(tok_res["found"], true);
        assert_eq!(tok_res["id"], u1_id);

        let (st_tok_bang, tok_bang) = json_req(&app, Method::GET, &format!("/users/by_token_bang?token={tok1}"), None).await;
        assert_eq!(st_tok_bang, StatusCode::OK, "tok_bang: {tok_bang}");
        assert_eq!(tok_bang["id"], u1_id);

        let (st_ctok, ctok_res) = json_req(&app, Method::GET, &format!("/users/by_confirm_token?token={ctok1}"), None).await;
        assert_eq!(st_ctok, StatusCode::OK, "ctok: {ctok_res}");
        assert_eq!(ctok_res["found"], true);

        let bad_sig = tamper_last_char(&tok1);
        let (st_tamper_tok, tamper_res) = json_req(&app, Method::GET, &format!("/users/by_token?token={bad_sig}"), None).await;
        assert_eq!(st_tamper_tok, StatusCode::OK);
        assert_eq!(tamper_res["found"], false);
        let (st_bang_miss, _) = json_req(&app, Method::GET, &format!("/users/by_token_bang?token={bad_sig}"), None).await;
        assert_eq!(st_bang_miss, StatusCode::NOT_FOUND);

        let (st_wrong_p, wrong_p) = json_req(&app, Method::GET, &format!("/users/by_confirm_token?token={tok1}"), None).await;
        assert_eq!(st_wrong_p, StatusCode::OK);
        assert_eq!(wrong_p["found"], false, "token from :password_reset must fail :email_confirm");

        let (st_rst, _) = json_req(&app, Method::POST, &format!("/users/{u1_id}/reset_password"), None).await;
        assert_eq!(st_rst, StatusCode::OK, "rst: {st_rst}");
        let (st_after_rst, after_rst) = json_req(&app, Method::GET, &format!("/users/by_token?token={tok1}"), None).await;
        assert_eq!(st_after_rst, StatusCode::OK, "after_rst: {after_rst}");
        assert_eq!(after_rst["found"], false, "changing password_digest must immediately invalidate old token");

        let sec = model_methods::token_signing_secret().unwrap();
        let u1_rec = db::mq_tok_user_find(&db, &db::MqTokUserFindParams { id: u1_id }).await.unwrap().unwrap();
        let expired = db::record_crypto::sign_model_token(
            &sec, "User", "password_reset", u1_rec.id, &u1_rec.token_state_password_reset(), Some(-10),
        ).unwrap();
        assert!(db::User::verify_token_for_password_reset(&sec, &expired).is_none());
        let (st_exp, exp_res) = json_req(&app, Method::GET, &format!("/users/by_token?token={expired}"), None).await;
        assert_eq!(st_exp, StatusCode::OK);
        assert_eq!(exp_res["found"], false, "expired token must return None");
    }
}
"##;

#[test]
fn r2b_live_sqlite_oracle_all_features() {
    run_live_oracle("r2b_full", R2B_ORACLE_APP, R2B_ORACLE_TESTS);
}

#[test]
fn r2b_emits_crypto_deps_and_fail_closed_startup() {
    let enc_dsl = r##"
application "enc_only", version: "0.1.0" do
  set :rust, :none
  database :sqlite, path: ":memory:"
  table :secrets do
    column :id, :bigint, primary_key: true
    column :val, :string, null: false
  end
  model :Secret, table: :secrets do
    encrypts :val
  end
  get "/" do text "ok" end
end
"##;
    let ir = compile("enc_only.rbst", enc_dsl).unwrap();
    let files = emit::files(&ir);
    let cargo = files.get("Cargo.toml").unwrap();
    assert!(cargo.contains("ring = \"0.17\""), "missing ring dep:\n{cargo}");
    assert!(cargo.contains("base64 = \"0.22\""), "missing base64 dep:\n{cargo}");
    let main_rs = files.get("src/main.rs").unwrap();
    assert!(main_rs.contains("db::record_crypto::init_from_env_fail_closed()"), "missing startup init:\n{main_rs}");

    let tok_dsl = r##"
application "tok_only", version: "0.1.0" do
  set :rust, :none
  database :sqlite, path: ":memory:"
  table :accounts do
    column :id, :bigint, primary_key: true
    column :email, :string, null: false
  end
  model :Account, table: :accounts do
    generates_token_for :magic_login, expires_in: 10.minutes
  end
  get "/" do text "ok" end
end
"##;
    let tok_ir = compile("tok_only.rbst", tok_dsl).unwrap();
    let tok_files = emit::files(&tok_ir);
    let tok_cargo = tok_files.get("Cargo.toml").unwrap();
    assert!(tok_cargo.contains("ring = \"0.17\""), "missing ring dep for tokens");
    assert!(tok_cargo.contains("base64 = \"0.22\""), "missing base64 dep for tokens");
    let tok_main = tok_files.get("src/main.rs").unwrap();
    assert!(!tok_main.contains("init_from_env_fail_closed"), "token-only app must not require encrypts env keys");
}

#[test]
fn r2b_negative_compile_time_diagnostics() {
    let non_det_dsl = r##"
application "bad_q", version: "0.1.0" do
  set :rust, :none
  database :sqlite, path: ":memory:"
  table :users do
    column :id, :bigint, primary_key: true
    column :ssn, :string, null: false
  end
  model :User, table: :users do
    encrypts :ssn
  end
  get "/u" do
    u = User.find_by(ssn: "123")
    render json: { found: !u.nil? }
  end
end
"##;
    let err1 = compile("bad_q.rbst", non_det_dsl).unwrap_err();
    assert!(format!("{err1:?}").contains("E-MODEL-ENCRYPTS-QUERY"), "expected E-MODEL-ENCRYPTS-QUERY, got: {err1:?}");

    let bad_tok_dsl = r##"
application "bad_tok", version: "0.1.0" do
  set :rust, :none
  database :sqlite, path: ":memory:"
  table :users do
    column :id, :bigint, primary_key: true
    column :email, :string, null: false
  end
  model :User, table: :users do
    generates_token_for :email_confirm
  end
  get "/tok" do
    u = User.find_by_token_for(:unknown_purpose, "abc")
    render json: { found: !u.nil? }
  end
end
"##;
    let err2 = compile("bad_tok.rbst", bad_tok_dsl).unwrap_err();
    assert!(format!("{err2:?}").contains("unknown token purpose"), "expected unknown token purpose error, got: {err2:?}");

    let bad_auth_dsl = r##"
application "bad_auth", version: "0.1.0" do
  set :rust, :none
  database :sqlite, path: ":memory:"
  table :users do
    column :id, :bigint, primary_key: true
    column :email, :string, null: false
    column :password_digest, :string, null: false, default: ""
  end
  model :User, table: :users do
    has_secure_password validations: false
  end
  post "/login" do
    u = User.authenticate_by(email: "a@b.com")
    render json: { found: !u.nil? }
  end
end
"##;
    let err3 = compile("bad_auth.rbst", bad_auth_dsl).unwrap_err();
    assert!(format!("{err3:?}").contains("E-MODEL-AUTH-BY"), "expected E-MODEL-AUTH-BY, got: {err3:?}");
}

#[test]
fn r2b_uuid_string_pk_token_live_oracle() {
    let dsl = r##"
application "r2b_uuid_pk", version: "0.1.0" do
  set :rust, :none
  use_layer :method_override
  database :sqlite, path: ":memory:"
  table :accounts do
    column :id, :string, primary_key: true
    column :email, :string, null: false
  end
  model :Account, table: :accounts do
    generates_token_for :invite, expires_in: 1.hour do email end
  end
  params :AcctIn do
    field :id, :string, in: :json
    field :email, :string, in: :json
  end
  params :TokQ do field :token, :string, in: :query end
  post "/accounts", params: :AcctIn do
    Account.insert(id: params[:id], email: params[:email])
    a = Account.find_by!(id: params[:id])
    render json: { id: a.id, tok: a.generate_token_for(:invite) }
  end
  get "/accounts/by_token", params: :TokQ do
    a = Account.find_by_token_for(:invite, params[:token])
    if a
      render json: { found: true, id: a.id, email: a.email }
    else
      render json: { found: false }
    end
  end
end
"##;
    let tests = r##"
#[cfg(test)]
mod uuid_tok_oracle {
    use super::*;
    use axum::http::{header, Method, Request, StatusCode};
    use std::sync::Arc;
    use tower::ServiceExt as _;
    #[tokio::test]
    async fn uuid_string_pk_round_trip() {
        std::env::set_var("SECRET_KEY_BASE", "uuid-secret-signing-key-32-bytes-minimum");
        let mut h = db::open_db().await.unwrap();
        db::run_migrations(&mut h).await.unwrap();
        db::prepare_all_queries(&mut h).await.unwrap();
        let app = routes::router(Arc::new(h));
        let req = Request::builder().method(Method::POST).uri("/accounts").header(header::CONTENT_TYPE, "application/json")
            .body(axum::body::Body::from(r#"{"id":"550e8400-e29b-41d4-a716-446655440000","email":"uuid@example.com"}"#)).unwrap();
        let res = app.clone().oneshot(req).await.unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let body: serde_json::Value = serde_json::from_slice(&axum::body::to_bytes(res.into_body(), 65536).await.unwrap()).unwrap();
        let tok = body["tok"].as_str().unwrap();
        let req2 = Request::builder().method(Method::GET).uri(format!("/accounts/by_token?token={tok}")).body(axum::body::Body::empty()).unwrap();
        let res2 = app.clone().oneshot(req2).await.unwrap();
        assert_eq!(res2.status(), StatusCode::OK);
        let v2: serde_json::Value = serde_json::from_slice(&axum::body::to_bytes(res2.into_body(), 65536).await.unwrap()).unwrap();
        assert_eq!(v2["found"], true);
        assert_eq!(v2["id"], "550e8400-e29b-41d4-a716-446655440000");
    }
}
"##;
    run_live_oracle("r2b_uuid_pk", dsl, tests);
}
