//! CP5b-2b model behaviour: nested queries, secure passwords, model defs, callbacks, and rescue_from.
use r2r_axum::{compile, emit};
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use crate::common;
static TMP_COUNTER: AtomicUsize = AtomicUsize::new(0);
fn make_temp_dir(prefix: &str) -> PathBuf {
    let id = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("r2r_axum_cp5b2b_{prefix}_{}_{}", std::process::id(), id));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}
const APP: &str = r##"
application "cp5b2b_behavior", version: "0.1.0" do
  set :rust, :none
  use_layer :method_override
  database :sqlite, path: ":memory:"

  table :accounts do
    column :id, :bigint, primary_key: true
    column :name, :string, null: false
    column :email_address, :string, null: false
    column :password_digest, :string, null: false, default: ""
    column :join_code, :string, null: false, default: ""
    column :ip_address, :string
  end
  table :audit_logs do
    column :id, :bigint, primary_key: true
    column :account_id, :bigint, null: false
    column :event, :string, null: false
  end

  record :AccountRow do
    field :id, :i64
    field :name, :string
  end

  query :active_user_by_email, args: { email_address: :string }, returns: :i64,
    sql: "SELECT COALESCE(MAX(id), 0) FROM accounts WHERE email_address = :email_address"
  query :count_accounts, args: {}, returns: :i64, sql: "SELECT COUNT(*) FROM accounts"
  query :count_audit, args: {}, returns: :i64, sql: "SELECT COUNT(*) FROM audit_logs"
  execute :insert_account, args: { name: :string },
    sql: "INSERT INTO accounts (name, email_address, password_digest, join_code) VALUES (:name, 'made@example.com', '', 'MADE')"
  execute :log_account_created, args: { account_id: :i64 },
    sql: "INSERT INTO audit_logs (account_id, event) VALUES (:account_id, 'created')"
  execute :log_account_deleted, args: { account_id: :i64 },
    sql: "INSERT INTO audit_logs (account_id, event) VALUES (:account_id, 'deleted')"

  model :Account, table: :accounts do
    has_secure_password validations: false, lookup: :active_user_by_email
    expr :generated_join_code, type: :string, sql: "upper(substr(hex(randomblob(4)), 1, 8))"

    query :account_by_ip, args: { ip_address: :string }, returns: :AccountRow?,
      sql: "SELECT id, name FROM accounts WHERE ip_address = :ip_address LIMIT 1"
    execute :touch_account, args: { id: :i64 },
      sql: "UPDATE accounts SET join_code = join_code WHERE id = :id"

    def self.banned?(ip_address) = exists?(ip_address: ip_address)

    def create_and_count(name)
      insert_account(name: name)
      count_accounts()
    end

    before_create { self.join_code ||= expr(:generated_join_code) }
    after_create_commit :log_account_created
    after_destroy_commit :log_account_deleted
  end

  serializer :AccountSerializer, model: :Account do
    attributes :id, :name
  end

  params :SessionParams do
    field :email_address, :string, in: :json
    field :password, :string, in: :json
  end
  params :AccountParams do
    field :name, :string, in: :json
  end
  params :SeedParams do
    field :email_address, :string, in: :json
    field :password, :string, in: :json
    field :ip_address, :string, in: :json
  end
  params :IdPath do
    field :id, :i64, in: :path
  end
  params :IpParams do
    field :ip_address, :string, in: :query
  end

  application_controller do
    rescue_from(ActiveRecord::RecordNotFound) { redirect_to("/not-found") }
  end

  post "/accounts", params: :AccountParams do
    id = Account.insert!(name: params[:name], email_address: "seed@example.com", password_digest: hash_password("x"), returning: :id)
    render json: { id: id }
  end
  post "/seed", params: :SeedParams do
    digest = hash_password(params[:password])
    id = Account.insert!(name: "Seed", email_address: params[:email_address], password_digest: digest, ip_address: params[:ip_address], returning: :id)
    render json: { id: id }
  end
  post "/session", params: :SessionParams do
    user = authenticate_account_by(email_address: params[:email_address], password: params[:password])
    if user
      render json: { id: user.id }
    else
      render json: { error: "invalid" }, status: 401
    end
  end
  get "/banned", params: :IpParams do
    render json: { banned: Account.banned?(params[:ip_address]) }
  end
  get "/created/:name" do
    count = create_and_count(params[:name])
    render json: { count: count }
  end
  get "/code/:id", params: :IdPath do
    account = Account.find(params[:id])
    if account
      render json: { join_code: account.join_code }
    else
      render json: { error: "missing" }, status: 404
    end
  end
  get "/account/:id", params: :IdPath do
    render json: AccountSerializer.render_one(Account.find(params[:id]))
  end
  get "/by_ip", params: :IpParams do
    row = db.account_by_ip(ip_address: params[:ip_address])
    if row
      render json: { name: row.name }
    else
      render json: { error: "none" }, status: 404
    end
  end
  post "/touch/:id", params: :IdPath do
    touched = db.touch_account(id: params[:id])
    render json: { touched: touched }
  end
  post "/rollback" do
    digest = hash_password("x")
    transaction do
      Account.insert!(name: "Gone", email_address: "gone@example.com", password_digest: digest, returning: :id)
      raise "boom"
    end
    render json: { ok: true }
  end
  post "/bulk_delete" do
    deleted = Account.where(name: "Gone2").delete_all
    render json: { deleted: deleted }
  end
  get "/stats" do
    render json: { accounts: db.count_accounts(), audit: db.count_audit() }
  end
end
"##;
const NEG: &str = r##"
application "cp5b2b_neg" do
  set :rust, :none
  table :accounts do
    column :id, :bigint, primary_key: true
    column :name, :string
  end
  model :Account, table: :accounts do
    has_secure_password validations: false
  end
end
"##;
#[test]
fn plain_app_has_zero_model_behavior_bloat() {
    let ir = compile(
        "plain_cp5b2b.rbst",
        "application \"plain_cp5b2b\" do\n  set :rust, :none\n  get \"/\" do\n    text(\"ok\")\n  end\nend\n",
    ).expect("plain app compiles");
    let files = emit::files(&ir);
    assert!(!files.contains_key("src/model_methods.rs"), "plain app must not emit model_methods.rs");
    assert!(!files["Cargo.toml"].contains("bcrypt"), "plain app must not depend on bcrypt:\n{}", files["Cargo.toml"]);
}
#[test]
fn rejects_secure_password_without_digest_column() {
    let err = compile("cp5b2b_neg.rbst", NEG).expect_err("missing digest column must fail closed");
    let code = err.diagnostics.first().and_then(|d| d.code.clone()).unwrap_or_default();
    assert_eq!(code, "E-MODEL-PASSWORD");
}
#[test]
fn emitted_behavior_files_are_wired() {
    let ir = compile("cp5b2b_oracle.rbst", APP).expect("CP5b2b oracle app must compile");
    let files = emit::files(&ir);
    assert!(files.contains_key("src/model_methods.rs"), "model_methods.rs missing");
    let routes = &files["src/routes.rs"];
    for needle in ["crate::model_methods::authenticate_account_by", "crate::model_methods::hash_password", "crate::model_methods::account_banned_q"] {
        assert!(routes.contains(needle), "route lowering missing {needle}");
    }
    let methods = &files["src/model_methods.rs"];
    assert!(methods.contains("authenticate_account_by"), "authenticate helper missing");
    assert!(methods.contains("bcrypt_verify"), "bcrypt verify missing");
    assert!(methods.contains("hash_password"), "hash_password missing");
    assert!(methods.contains("account_banned_q"), "class def missing");
    assert!(methods.contains("account_create_and_count"), "instance def missing");
    assert!(methods.contains("run_post_commit"), "callback runner missing");
    assert!(methods.contains("PostCommit::Cb"), "post-commit variants missing");
    assert!(files["Cargo.toml"].contains("bcrypt"), "password models must pin bcrypt");
    assert!(files["Cargo.toml"].contains("\"0.17\""), "bcrypt must pin 0.17");
    let db = &files["src/db.rs"];
    assert!(db.contains("mq_pw_account"), "password lookup query missing");
    assert!(db.contains("mq_def_account_0"), "exists? query missing");
    assert!(db.contains("mq_bc_account_join_code"), "before_create expr query missing");
    assert!(db.contains("account_by_ip"), "nested model query missing");
    assert!(db.contains("touch_account"), "nested model execute missing");
    assert!(files.contains_key("Cargo.lock"), "bcrypt app must pin Cargo.lock");
    for (rel, body) in &files {
        if rel.ends_with(".rs") {
            assert!(!body.contains("unsafe "), "unsafe found in {rel}");
        }
    }
}
#[test]
fn nested_queries_and_callbacks_live_oracle() {
    let ir = compile("cp5b2b_oracle.rbst", APP).expect("CP5b2b oracle app must compile");
    let mut files = emit::files(&ir);
    files.get_mut("src/main.rs").unwrap().push_str(LIVE_TESTS);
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
        "CP5b2b emitted crate failed RUSTFLAGS=-Dwarnings cargo test --locked:\nSTDOUT:\n{}\nSTDERR:\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
}
const LIVE_TESTS: &str = r##"
#[cfg(test)]
mod cp5b2b_oracle {
    use super::*;
    use axum::http::{header, Method, Request, StatusCode};
    use tower::ServiceExt as _;

    async fn build_app() -> axum::Router {
        let mut handle = db::open_db().await.unwrap();
        db::run_migrations(&mut handle).await.unwrap();
        db::prepare_all_queries(&mut handle).await.unwrap();
        routes::router(std::sync::Arc::new(handle))
    }

    async fn json_req(app: &axum::Router, method: Method, uri: &str, body: Option<serde_json::Value>) -> (StatusCode, serde_json::Value) {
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
    async fn model_behavior_oracle() {
        let app = build_app().await;
        let (st, seed) = json_req(&app, Method::POST, "/seed", Some(serde_json::json!({
            "email_address": "a@example.com", "password": "secret123", "ip_address": "10.0.0.1"
        }))).await;
        assert_eq!(st, StatusCode::OK, "seed failed: {seed}");
        assert!(seed.get("id").is_some(), "seed body missing id: {seed}");
        let seed_id = seed["id"].as_i64().expect("seed id must be numeric");

        let (st, ok) = json_req(&app, Method::POST, "/session", Some(serde_json::json!({
            "email_address": "a@example.com", "password": "secret123"
        }))).await;
        assert_eq!(st, StatusCode::OK, "valid password failed: {ok}");
        assert_eq!(ok["id"], serde_json::json!(seed_id), "session body must carry id: {ok}");
        let (st, bad) = json_req(&app, Method::POST, "/session", Some(serde_json::json!({
            "email_address": "a@example.com", "password": "wrong"
        }))).await;
        assert_eq!(st, StatusCode::UNAUTHORIZED, "wrong password must be 401: {bad}");
        let (st, unknown) = json_req(&app, Method::POST, "/session", Some(serde_json::json!({
            "email_address": "ghost@example.com", "password": "secret123"
        }))).await;
        assert_eq!(st, StatusCode::UNAUTHORIZED, "unknown email must be 401: {unknown}");

        let (bst, bc) = json_req(&app, Method::GET, "/banned?ip_address=10.0.0.1", None).await;
        assert_eq!(bst, StatusCode::OK, "banned route failed: {bc}");
        assert_eq!(bc["banned"], serde_json::json!(true), "banned? exists predicate");
        let (_, clean) = json_req(&app, Method::GET, "/banned?ip_address=10.9.9.9", None).await;
        assert_eq!(clean["banned"], serde_json::json!(false), "clean ip must not be banned");

        let (_, code) = json_req(&app, Method::GET, &format!("/code/{seed_id}"), None).await;
        let join_code = code["join_code"].as_str().unwrap_or_default().to_string();
        assert_eq!(join_code.len(), 8, "before_create expr must populate join_code: {code}");

        let (_, created) = json_req(&app, Method::GET, "/created/bob", None).await;
        assert_eq!(created["count"], serde_json::json!(2), "multi-statement def must run: {created}");

        let (st, extra) = json_req(&app, Method::POST, "/accounts", Some(serde_json::json!({ "name": "Gone2" }))).await;
        assert_eq!(st, StatusCode::OK, "extra insert failed: {extra}");
        let (_, stats) = json_req(&app, Method::GET, "/stats", None).await;
        assert_eq!(stats["accounts"], serde_json::json!(3), "stats accounts: {stats}");
        assert_eq!(stats["audit"], serde_json::json!(2), "after_create_commit audit rows: {stats}");

        let (_, del) = json_req(&app, Method::POST, "/bulk_delete", None).await;
        assert_eq!(del["deleted"], serde_json::json!(1), "delete_all must drop one row: {del}");
        let (_, stats2) = json_req(&app, Method::GET, "/stats", None).await;
        assert_eq!(stats2["accounts"], serde_json::json!(2), "delete_all must not fire destroy callbacks: {stats2}");
        assert_eq!(stats2["audit"], serde_json::json!(2), "delete_all must skip after_destroy_commit: {stats2}");

        let (st, rb) = json_req(&app, Method::POST, "/rollback", None).await;
        assert_eq!(st, StatusCode::INTERNAL_SERVER_ERROR, "raise must abort the transaction: {rb}");
        let (_, stats3) = json_req(&app, Method::GET, "/stats", None).await;
        assert_eq!(stats3["accounts"], serde_json::json!(2), "rollback must not insert: {stats3}");
        assert_eq!(stats3["audit"], serde_json::json!(2), "rollback must not fire commit callbacks: {stats3}");

        let (_, ip) = json_req(&app, Method::GET, "/by_ip?ip_address=10.0.0.1", None).await;
        assert_eq!(ip["name"], serde_json::json!("Seed"), "nested model query must run: {ip}");
        let (st, none) = json_req(&app, Method::GET, "/by_ip?ip_address=10.8.8.8", None).await;
        assert_eq!(st, StatusCode::NOT_FOUND, "nested query miss: {none}");

        let (_, touched) = json_req(&app, Method::POST, &format!("/touch/{seed_id}"), None).await;
        assert_eq!(touched["touched"], serde_json::json!(1), "nested model execute must run: {touched}");

        let (st, found) = json_req(&app, Method::GET, &format!("/account/{seed_id}"), None).await;
        assert_eq!(st, StatusCode::OK, "serializer render failed: {found}");
        assert_eq!(found["id"], serde_json::json!(seed_id), "serializer body: {found}");

        let res = app.clone().oneshot(Request::builder().method(Method::GET).uri("/account/9999").body(axum::body::Body::empty()).unwrap()).await.unwrap();
        assert_eq!(res.status(), StatusCode::FOUND, "rescue_from must redirect on missing record");
        let loc = res.headers().get(header::LOCATION).and_then(|v| v.to_str().ok()).unwrap_or_default();
        assert_eq!(loc, "/not-found", "rescue_from redirect target");
    }
}
"##;
