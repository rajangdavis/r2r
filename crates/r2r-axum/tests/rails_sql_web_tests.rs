//! Rails-shaped SQL web ergonomics: split path/query/form params, SQL session/flash,
//! redirect_to, head, and zero-overhead pure JSON SQL routes.

use r2r_axum::{compile, emit_files};
use std::path::PathBuf;
use crate::common;
use std::sync::atomic::{AtomicU64, Ordering};

const MIXED_APP: &str = r##"
application "rails_sql_web_demo", version: "0.1.0" do
  set :rust, :none
  database :sqlite, path: ":memory:"

  table :users do
    column :id, :i64, primary_key: true
    column :email, :string, null: false
    column :name, :string
  end

  table :rooms do
    column :id, :i64, primary_key: true
    column :name, :string
  end

  table :messages do
    column :id, :i64, primary_key: true
    column :room_id, :i64
    column :body, :string
  end

  record :UserRow do
    field :id, :i64
    field :email, :string
    field :name, :string
  end

  record :RoomRow do
    field :id, :i64
    field :name, :string
  end

  query :find_user_by_email, args: { email: :string }, returns: :UserRow?, sql: "SELECT id, email, name FROM users WHERE email = :email LIMIT 1"
  query :find_room, args: { id: :i64 }, returns: :RoomRow?, sql: "SELECT id, name FROM rooms WHERE id = :id LIMIT 1"
  query :count_users, returns: :i64, sql: "SELECT COUNT(*) FROM users"

  params :RoomShowParams do
    field :id, :i64, in: :path
    field :page, :i64, in: :query, optional: true
  end

  params :MessageParams do
    field :id, :i64, in: :path
    field :body, :string, in: :form
  end

  params :SessionParams do
    field :email, :string, in: :form
    field :password, :string, in: :form
  end

  get "/rooms/:id", params: :RoomShowParams do
    room = db.find_room(id: params[:id])
    render json: { room: room, page: params[:page] || 1 }
  end

  post "/rooms/:id/messages", params: :MessageParams do
    room = db.find_room(id: params[:id])
    render json: { room_id: params[:id], body: params[:body], room: room }
  end

  post "/login", params: :SessionParams do
    user = db.find_user_by_email(email: params[:email])
    if user.nil?
      redirect_to "/login", alert: "sign in"
    else
      session[:user] = user.email
      render json: { ok: true, user: user.email }
    end
  end

  get "/whoami" do
    found = db.find_user_by_email(email: session[:user] || "")
    render json: { user: session[:user] || "", found: found }
  end

  get "/admin" do
    db.count_users
    return head :forbidden unless session[:user]
    render plain: "ok"
  end

  delete "/session" do
    db.count_users
    reset_session
    redirect_to "/login", status: :see_other, notice: "Signed out"
  end
end
"##;

const PURE_JSON_APP: &str = r##"
application "rails_sql_pure_json", version: "0.1.0" do
  set :rust, :none
  database :sqlite, path: ":memory:"

  table :chirps do
    column :id, :i64, primary_key: true
    column :body, :string
  end

  record :ChirpRow do
    field :id, :i64
    field :body, :string
  end

  query :list_chirps, returns: list(:ChirpRow), sql: "SELECT id, body FROM chirps ORDER BY id DESC"

  get "/chirps" do
    chirps = db.list_chirps()
    render json: chirps
  end
end
"##;

fn make_temp_dir(prefix: &str) -> PathBuf {
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let id = SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "r2r_axum_sql_web_{prefix}_{}_{}",
        std::process::id(),
        id
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn mixed_path_form_params_split_without_hidden_id_field() {
    let ir = compile("mixed_form.rbst", MIXED_APP).unwrap();
    let files = emit_files(&ir);
    let routes = &files["src/routes.rs"];
    assert!(
        routes.contains("pub struct __FormMessageParams {\n    pub body: String,\n}"),
        "form aux struct must contain only body:\n{}",
        routes
    );
    assert!(!routes.contains("pub struct __FormMessageParams {\n    pub id:"));
    assert!(routes.contains(
        "axum::extract::Path(path_id): axum::extract::Path<i64>"
    ));
    assert!(
        routes.contains("axum::Form(form_params): axum::Form<__FormMessageParams>")
            || routes.contains(
                "axum::extract::Form(form_params): axum::extract::Form<__FormMessageParams>"
            ),
        "form extractor missing:\n{routes}"
    );
    assert!(!routes.contains(
        "axum::extract::Form(form_params): axum::extract::Form<MessageParams>"
    ));
}

#[test]
fn mixed_path_query_params_split_without_id_query_key() {
    let ir = compile("mixed_query.rbst", MIXED_APP).unwrap();
    let files = emit_files(&ir);
    let routes = &files["src/routes.rs"];
    assert!(
        routes.contains(
            "pub struct __QueryRoomShowParams {\n    #[serde(default)]\n    pub page: Option<i64>,\n}"
        ),
        "query aux struct must contain only page:\n{}",
        routes
    );
    assert!(!routes.contains("pub struct __QueryRoomShowParams {\n    pub id:"));
    assert!(routes.contains(
        "axum::extract::Query(query_params): axum::extract::Query<__QueryRoomShowParams>"
    ));
    assert!(!routes.contains(
        "axum::extract::Query(query_params): axum::extract::Query<RoomShowParams>"
    ));
}

#[test]
fn sql_session_flash_redirect_and_reset_lower_to_real_axum() {
    let ir = compile("sql_session.rbst", MIXED_APP).unwrap();
    let files = emit_files(&ir);
    let routes = &files["src/routes.rs"];
    assert!(routes.contains("crate::web_runtime::SessionStore::from_headers(&headers)"));
    assert!(routes.contains("__session.set(\"user\""));
    assert!(routes.contains("__flash.set_next(\"alert\""));
    assert!(routes.contains("__flash.set_next(\"notice\""));
    assert!(routes.contains("axum::http::header::LOCATION"));
    assert!(routes.contains("__session.reset()"));
    assert!(routes.contains("__web_bag.apply(__res)"));
    assert!(routes.contains("axum::Json("), "SQL JSON render must not be a label stub");
    assert!(!routes.contains("\"POST /login\""));
    assert!(!routes.contains("\"GET /whoami\""));
}

#[test]
fn sql_head_and_early_return_guards_lower_cleanly() {
    let ir = compile("sql_head.rbst", MIXED_APP).unwrap();
    let files = emit_files(&ir);
    let routes = &files["src/routes.rs"];
    assert!(routes.contains("return axum::http::StatusCode::from_u16(403)"), "missing head guard:\n{routes}");
    assert!(routes.contains("from_u16(303)"));
    assert!(routes.contains("axum::http::header::LOCATION"));
}

#[test]
fn pure_sql_json_route_emits_zero_web_runtime_overhead() {
    let ir = compile("pure_json.rbst", PURE_JSON_APP).unwrap();
    let files = emit_files(&ir);
    let routes = &files["src/routes.rs"];
    assert!(routes.contains("axum::Json("));
    assert!(!routes.contains("axum::http::HeaderMap"));
    assert!(!routes.contains("SessionStore"));
    assert!(!routes.contains("FlashStore"));
    assert!(!routes.contains("WebResponseBag"));
    assert!(!files.contains_key("src/web_runtime.rs"));
}

#[test]
fn generated_sql_session_web_crate_compiles() {
    let dir = make_temp_dir("compile");
    let ir = compile(dir.join("app.rbst").to_str().unwrap(), MIXED_APP).unwrap();
    let files = emit_files(&ir);
    let out_dir = dir.join("out");
    for (rel, content) in &files {
        let full = out_dir.join(rel);
        if let Some(p) = full.parent() {
            std::fs::create_dir_all(p).unwrap();
        }
        std::fs::write(full, content).unwrap();
    }
    let target_dir = common::shared_emitted_target_dir();
    let out = common::run_cargo_offline_first(
        &["check", "--locked"],
        &out_dir.join("Cargo.toml"),
        Some(&target_dir),
        true,
    );
    assert!(
        out.status.success(),
        "Generated SQL web crate failed RUSTFLAGS=-Dwarnings cargo check --locked:\nSTDOUT:\n{}\nSTDERR:\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn split_params_emit_check_serde_attrs_and_compile() {
    let src = r##"
application "split_params_check_demo", version: "0.1.0" do
  set :rust, :none
  database :sqlite, path: ":memory:"

  params :SplitPostParams do
    field :id, :i64, in: :path
    field :body, :string, in: :form, min_length: 1, max_length: 80, name: "message_body"
    field :page, :i64, in: :query, min: 1, default: 1
  end

  post "/rooms/:id/posts", params: :SplitPostParams do
    render json: { room_id: params[:id], body: params[:body], page: params[:page] }
  end
end
"##;
    let dir = make_temp_dir("split_check");
    let ir = compile(dir.join("app.rbst").to_str().unwrap(), src).unwrap();
    let mut files = emit_files(&ir);
    let routes = files["src/routes.rs"].clone();
    assert!(
        routes.contains("impl __FormSplitPostParams {\n    pub fn check(&self) -> Vec<(String, String)>"),
        "missing __FormSplitPostParams::check():\n{routes}"
    );
    assert!(
        routes.contains("impl __QuerySplitPostParams {\n    pub fn check(&self) -> Vec<(String, String)>"),
        "missing __QuerySplitPostParams::check():\n{routes}"
    );
    assert!(
        routes.contains("#[serde(rename = \"message_body\")]\n    pub body: String,"),
        "missing serde rename on split form struct:\n{routes}"
    );
    assert!(
        routes.contains("#[serde(default)]\n    pub page: i64,"),
        "missing serde default on split query struct:\n{routes}"
    );
    files.get_mut("src/routes.rs").unwrap().push_str(
        r##"
#[cfg(test)]
mod split_params_oracle_tests {
    use super::*;

    #[test]
    fn split_structs_validate_and_deserialize() {
        let form_empty = __FormSplitPostParams { body: String::new() };
        assert!(!form_empty.check().is_empty());
        let form_too_long = __FormSplitPostParams { body: "x".repeat(81) };
        assert!(!form_too_long.check().is_empty());
        let form_ok: __FormSplitPostParams = serde_json::from_str(r#"{"message_body":"hello"}"#).unwrap();
        assert!(form_ok.check().is_empty());
        assert_eq!(form_ok.body, "hello");

        let query_bad = __QuerySplitPostParams { page: 0 };
        assert!(!query_bad.check().is_empty());
        let query_default: __QuerySplitPostParams = serde_json::from_str("{}").unwrap();
        assert_eq!(query_default.page, 0);
        let query_ok: __QuerySplitPostParams = serde_json::from_str(r#"{"page":2}"#).unwrap();
        assert!(query_ok.check().is_empty());
    }
}
"##,
    );
    let out_dir = dir.join("out");
    for (rel, content) in &files {
        let full = out_dir.join(rel);
        if let Some(p) = full.parent() {
            std::fs::create_dir_all(p).unwrap();
        }
        std::fs::write(full, content).unwrap();
    }
    let target_dir = common::shared_emitted_target_dir();
    let out = common::run_cargo_offline_first(
        &["test", "--locked"],
        &out_dir.join("Cargo.toml"),
        Some(&target_dir),
        true,
    );
    let _ = std::fs::remove_dir_all(&dir);
    assert!(
        out.status.success(),
        "Generated split-params crate failed RUSTFLAGS=-Dwarnings cargo test --locked:\nSTDOUT:\n{}\nSTDERR:\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
}
