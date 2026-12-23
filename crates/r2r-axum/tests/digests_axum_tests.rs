//! Stage 2 E2E `--locked --offline` oracle and `E-SECRET-LEAK` tests for `digests :col` in `r2r-axum`.

use crate::common;
use r2r_axum::{compile, emit, AxumDomain};
use r2r_core::Domain;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};

static SEQ: AtomicUsize = AtomicUsize::new(0);

fn make_temp_dir(tag: &str) -> PathBuf {
    let n = SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("r2r_digests_axum_{tag}_{}_{n}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn assert_secret_leak(label: &str, src: &str) {
    let err = AxumDomain.check("leak.rbst", src).expect_err(label);
    let has_code = err.diagnostics.iter().any(|d| d.code.as_deref() == Some("E-SECRET-LEAK"));
    assert!(has_code, "{label}: expected E-SECRET-LEAK diagnostic, got: {err}");
}

const DIGESTS_PLAIN_DEPS_APP: &str = r##"
application "digests_plain_deps", version: "0.1.0" do
  set :rust, :none
  database :sqlite, path: ":memory:"
  table :sessions do
    column :id, :bigint, primary_key: true
    column :token, :string, null: false
    column :label, :string, null: false
  end
  model :Session, table: :sessions do
    digests :token
  end
  params :LookupParams do
    field :token, :string, in: :query
  end
  get "/lookup", params: :LookupParams do
    s = Session.find_by(token: params[:token])
    render json: { found: !s.nil? }
  end
end
"##;

const DIGESTS_ORACLE_APP: &str = r##"
application "digests_axum_oracle", version: "0.1.0" do
  set :rust, :none
  use_layer :method_override
  database :sqlite, path: ":memory:"

  table :sessions do
    column :id, :bigint, primary_key: true
    column :token, :string, null: false
    column :recovery_email, :string, null: false
    column :backup_token, :string
    column :label, :string, null: false
  end

  model :Session, table: :sessions do
    digests :token
    digests :recovery_email, downcase: true
    digests :backup_token
  end

  params :CreateSessionParams do
    field :token, :string, in: :json
    field :email, :string, in: :json
    field :backup, :string, in: :json, optional: true
  end
  params :TokenQuery do
    field :token, :string, in: :query
  end
  params :EmailQuery do
    field :email, :string, in: :query
  end
  params :RotateParams do
    field :id, :i64, in: :path
    field :token, :string, in: :json
  end
  params :TrackedRotateParams do
    field :token, :string, in: :json
    field :next_token, :string, in: :json
  end

  post "/sessions", params: :CreateSessionParams do
    raw = SecretString.new(params[:token])
    id = Session.insert!(token: raw, recovery_email: params[:email], backup_token: params[:backup], label: "web", returning: :id)
    render json: { id: id }
  end

  post "/sessions/tracked", params: :CreateSessionParams do
    raw = SecretString.new(params[:token])
    s = Session.new(id: 0, token: raw, recovery_email: params[:email], backup_token: nil, label: "tracked").track
    s.save!
    render json: { id: s.id, label: s.label }
  end

  get "/sessions/find_by", params: :TokenQuery do
    raw = SecretString.new(params[:token])
    s = Session.find_by(token: raw)
    if s
      render json: { found: true, id: s.id, label: s.label }
    else
      render json: { found: false }, status: 404
    end
  end

  get "/sessions/where_first", params: :TokenQuery do
    raw = SecretString.new(params[:token])
    s = Session.where(token: raw).first
    if s
      render json: { found: true, id: s.id, label: s.label }
    else
      render json: { found: false }, status: 404
    end
  end

  get "/sessions/by_email", params: :EmailQuery do
    s = Session.find_by(recovery_email: params[:email])
    if s
      render json: { found: true, id: s.id }
    else
      render json: { found: false }, status: 404
    end
  end

  post "/sessions/:id/update_all", params: :RotateParams do
    raw = SecretString.new(params[:token])
    n = Session.where(id: params[:id]).update_all(token: raw)
    render json: { updated: n }
  end

  post "/sessions/tracked_update", params: :TrackedRotateParams do
    raw = SecretString.new(params[:token])
    next_raw = SecretString.new(params[:next_token])
    s = Session.find_by!(token: raw).track
    ok = s.update(token: next_raw)
    render json: { ok: ok, id: s.id }
  end

  post "/sessions/setter_update", params: :TrackedRotateParams do
    raw = SecretString.new(params[:token])
    next_raw = SecretString.new(params[:next_token])
    s = Session.find_by!(token: raw).track
    s.token = next_raw
    s.save!
    render json: { id: s.id }
  end
end
"##;

const DIGESTS_ORACLE_TESTS: &str = r##"
#[cfg(test)]
mod digests_oracle {
    use super::*;
    use axum::http::{header, Method, Request, StatusCode};
    use std::sync::Arc;
    use tower::ServiceExt as _;

    const ABC_SHA256: &str = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
    const DEF_SHA256: &str = "cb8379ac2098aa165029e3938a51da0bcecfc008fd6795f401178647f96c5b34";
    const GHI_SHA256: &str = "50ae61e841fac4e8f9e40baf2ad36ec868922ea48368c18f9535e47db56dd7fb";
    const XYZ_SHA256: &str = "3608bca1e44ea6c4d268eb6db02260269892c0b42b86bbf1e77a6fa16c3c9282";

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

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn digests_axum_e2e_secret_string_and_sql() {
        let mut handle = db::open_db().await.unwrap();
        db::run_migrations(&mut handle).await.unwrap();
        db::prepare_all_queries(&mut handle).await.unwrap();
        let db = Arc::new(handle);
        let app = routes::router(db.clone());

        let (st, created) = json_req(&app, Method::POST, "/sessions", Some(serde_json::json!({
            "token": "abc",
            "email": "Alice@Example.COM"
        }))).await;
        assert_eq!(st, StatusCode::OK, "create failed: {created}");
        let sid = created["id"].as_i64().unwrap();

        let (raw_tok, raw_email, raw_bak): (String, String, Option<String>) = db.with_tx(|c| {
            c.query_row("SELECT token, recovery_email, backup_token FROM sessions WHERE id = ?1", (sid,), |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
                .map_err(|e| e.to_string())
        }).unwrap();
        assert_eq!(raw_tok, ABC_SHA256);
        assert_eq!(raw_email, "ff8d9819fc0e12bf0d24892e45987e249a28dce836a85cad60e28eaaa8c6d976");
        assert_eq!(raw_bak, None);

        let (st, f1) = json_req(&app, Method::GET, "/sessions/find_by?token=abc", None).await;
        assert_eq!(st, StatusCode::OK, "find_by failed: {f1}");
        assert_eq!(f1["id"], sid);
        assert_eq!(f1["label"], "web");

        let (st, _) = json_req(&app, Method::GET, "/sessions/find_by?token=ABC", None).await;
        assert_eq!(st, StatusCode::NOT_FOUND, "case-sensitive token must not match");

        let (st, f2) = json_req(&app, Method::GET, "/sessions/where_first?token=abc", None).await;
        assert_eq!(st, StatusCode::OK, "where_first failed: {f2}");
        assert_eq!(f2["id"], sid);

        let (st, em) = json_req(&app, Method::GET, "/sessions/by_email?email=ALICE@example.com", None).await;
        assert_eq!(st, StatusCode::OK, "by_email downcase failed: {em}");
        assert_eq!(em["id"], sid);

        let (st, tr_upd) = json_req(&app, Method::POST, "/sessions/tracked_update", Some(serde_json::json!({
            "token": "abc",
            "next_token": "def"
        }))).await;
        assert_eq!(st, StatusCode::OK, "tracked_update failed: {tr_upd}");
        assert_eq!(tr_upd["ok"], true);
        let after_tr: String = db.with_tx(|c| {
            c.query_row("SELECT token FROM sessions WHERE id = ?1", (sid,), |r| r.get(0)).map_err(|e| e.to_string())
        }).unwrap();
        assert_eq!(after_tr, DEF_SHA256);

        let (st, set_upd) = json_req(&app, Method::POST, "/sessions/setter_update", Some(serde_json::json!({
            "token": "def",
            "next_token": "ghi"
        }))).await;
        assert_eq!(st, StatusCode::OK, "setter_update failed: {set_upd}");
        let after_set: String = db.with_tx(|c| {
            c.query_row("SELECT token FROM sessions WHERE id = ?1", (sid,), |r| r.get(0)).map_err(|e| e.to_string())
        }).unwrap();
        assert_eq!(after_set, GHI_SHA256);

        let (st, ua) = json_req(&app, Method::POST, &format!("/sessions/{sid}/update_all"), Some(serde_json::json!({
            "token": "xyz"
        }))).await;
        assert_eq!(st, StatusCode::OK, "update_all failed: {ua}");
        assert_eq!(ua["updated"], 1);
        let after_ua: String = db.with_tx(|c| {
            c.query_row("SELECT token FROM sessions WHERE id = ?1", (sid,), |r| r.get(0)).map_err(|e| e.to_string())
        }).unwrap();
        assert_eq!(after_ua, XYZ_SHA256);

        let (st, tr_new) = json_req(&app, Method::POST, "/sessions/tracked", Some(serde_json::json!({
            "token": "abc",
            "email": "bob@example.com"
        }))).await;
        assert_eq!(st, StatusCode::OK, "tracked new failed: {tr_new}");
        let tid = tr_new["id"].as_i64().unwrap();
        let after_new: String = db.with_tx(|c| {
            c.query_row("SELECT token FROM sessions WHERE id = ?1", (tid,), |r| r.get(0)).map_err(|e| e.to_string())
        }).unwrap();
        assert_eq!(after_new, ABC_SHA256);
    }
}
"##;

#[test]
fn digests_cargo_deps_lockfile_and_e2e_locked_offline_oracle() {
    let plain_ir = compile("digests_plain.rbst", DIGESTS_PLAIN_DEPS_APP).expect("plain digests app compiles");
    let plain_files = emit::files(&plain_ir);
    let plain_toml = &plain_files["Cargo.toml"];
    assert!(plain_toml.contains("sha2 = { version = \"0.11\", default-features = false }"), "missing sha2: {plain_toml}");
    for forbidden in ["ring =", "base64 =", "subtle =", "zeroize ="] {
        assert!(!plain_toml.contains(forbidden), "digest-only app must omit {forbidden}: {plain_toml}");
    }
    let plain_lock = plain_files.get("Cargo.lock").expect("plain digests app must emit Cargo.lock");
    assert!(plain_lock.contains("name = \"sha2\""), "Cargo.lock must pin sha2");

    let ir = compile("digests_oracle.rbst", DIGESTS_ORACLE_APP).expect("digests oracle compiles with 0 E-SECRET-LEAK");
    let mut files = emit::files(&ir);
    let toml = &files["Cargo.toml"];
    assert!(toml.contains("sha2 = { version = \"0.11\", default-features = false }"), "missing sha2: {toml}");
    assert!(!toml.contains("ring ="), "digests oracle must omit ring: {toml}");
    assert!(!toml.contains("base64 ="), "digests oracle must omit base64: {toml}");
    assert!(!toml.contains("subtle ="), "digests oracle must omit subtle: {toml}");
    let lock = files.get("Cargo.lock").expect("digests oracle must emit Cargo.lock");
    assert!(lock.contains("name = \"sha2\""), "Cargo.lock must pin sha2");

    files.get_mut("src/main.rs").unwrap().push_str(DIGESTS_ORACLE_TESTS);
    let dir = make_temp_dir("oracle");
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
        "digests_axum_oracle failed RUSTFLAGS=-Dwarnings cargo test --locked:\nSTDOUT:\n{}\nSTDERR:\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
}

fn wrap_session_route(body: &str) -> String {
    format!(r##"
application "neg_digests", version: "0.1.0" do
  database :sqlite, path: ":memory:"
  table :sessions do
    column :id, :bigint, primary_key: true
    column :token, :string, null: false
    column :label, :string, null: false
  end
  table :notes do
    column :id, :bigint, primary_key: true
    column :session_id, :bigint, null: false
    column :token, :string, null: false
  end
  table :plains do
    column :id, :bigint, primary_key: true
    column :token, :string, null: false
  end
  model :Session, table: :sessions do
    digests :token
    has_many :notes, foreign_key: :session_id
    scope :active, -> {{ where(label: "active") }}
  end
  model :Note, table: :notes do
    belongs_to :session, foreign_key: :session_id
  end
  model :Plain, table: :plains do end
  post "/neg" do
    raw = SecretString.new("secret-val")
{body}
    text "ok"
  end
end
"##)
}

#[test]
fn negative_secret_leak_rejects_non_digested_cols_plain_models_and_sinks() {
    assert_secret_leak("insert_non_digested", &wrap_session_route("    Session.insert!(token: raw, label: raw)"));
    assert_secret_leak("find_by_non_digested", &wrap_session_route("    Session.find_by(label: raw)"));
    assert_secret_leak("update_all_non_digested", &wrap_session_route("    Session.where(id: 1).update_all(label: raw)"));
    assert_secret_leak("tracked_var_update_non_digested", &wrap_session_route("    s = Session.find(1)\n    s.update(label: raw)"));
    assert_secret_leak("tracked_chain_update_non_digested", &wrap_session_route("    s = Session.find(1).track\n    s.update!(label: raw)"));
    assert_secret_leak("plain_model_insert", &wrap_session_route("    Plain.insert!(token: raw)"));
    assert_secret_leak("raw_sql_where_param", &wrap_session_route("    Session.where(\"token = :t\", t: raw)"));
    assert_secret_leak("raw_sql_where_same_key_positional", &wrap_session_route("    Session.where(\"token = :token\", token: raw)"));
    assert_secret_leak("raw_sql_where_not_same_key_positional", &wrap_session_route("    Session.where.not(\"token = :token\", token: raw)"));
    assert_secret_leak("assoc_chain_create", &wrap_session_route("    Session.find(1).notes.create(token: raw)"));
    assert_secret_leak("assoc_var_update", &wrap_session_route("    s = Session.find(1)\n    n = s.notes.first\n    n.update(token: raw)"));
    assert_secret_leak("assoc_where_not", &wrap_session_route("    s = Session.find(1)\n    s.notes.where.not(token: raw)"));
    assert_secret_leak("secret_bytes_on_digested_col", &wrap_session_route("    rb = SecretBytes.new(\"secret-bytes\")\n    Session.insert!(token: rb, label: \"ok\")"));
    assert_secret_leak("array_wrapped_secret_on_digested_col", &wrap_session_route("    arr = [raw]\n    Session.insert!(token: arr, label: \"ok\")"));
    assert_secret_leak("tracked_setter_non_digested", &wrap_session_route("    s = Session.find(1).track\n    s.label = raw"));
    assert_secret_leak("tracked_setter_secret_bytes", &wrap_session_route("    s = Session.find(1).track\n    s.token = SecretBytes.new(\"b\")"));
    assert_secret_leak("model_new_non_digested", &wrap_session_route("    Session.new(id: 0, token: raw, label: raw)"));
    assert_secret_leak("where_not_non_digested", &wrap_session_route("    Session.where.not(label: raw)"));
    assert_secret_leak("branch_mixed_model_var_update", &wrap_session_route("    if true\n      s = Plain.find(1).track\n    else\n      s = Session.find(1).track\n    end\n    s.update(token: raw)"));
    assert_secret_leak("to_s_on_digested_col", &wrap_session_route("    Session.insert!(token: raw.to_s, label: \"ok\")"));
    assert_secret_leak("render_json_secret", &wrap_session_route("    render json: { t: raw }"));
    assert_secret_leak("logger_info_secret", &wrap_session_route("    logger.info(raw)"));
    assert_secret_leak(
        "unmodelled_create",
        "application \"a\" do\n  post \"/x\" do\n    raw = SecretString.new(\"k\")\n    Session.create(token: raw, label: raw)\n    text \"ok\"\n  end\nend",
    );

    // Positive checks: same-model where.not and declared scope chains still compile cleanly.
    AxumDomain
        .check("ok_where_not.rbst", &wrap_session_route("    _rows = Session.where.not(token: raw).all"))
        .expect("Session.where.not(token: raw) must pass E-SECRET-LEAK");
    AxumDomain
        .check("ok_scope_chain.rbst", &wrap_session_route("    _rows = Session.active.where(token: raw).all"))
        .expect("Session.active.where(token: raw) must pass E-SECRET-LEAK");
}
