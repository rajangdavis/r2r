//! Executable-oracle tests for Stage 2 r2r-axum validations, 422 ValidationErrors, and create_table.

use crate::common;

use r2r_axum::{compile, emit};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

static SEQ: AtomicUsize = AtomicUsize::new(0);

fn make_temp_dir(tag: &str) -> PathBuf {
    let n = SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("r2r_r1a_axum_{tag}_{}_{n}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn write_file(root: &Path, rel: &str, body: &str) {
    let full = root.join(rel);
    if let Some(p) = full.parent() {
        std::fs::create_dir_all(p).unwrap();
    }
    std::fs::write(full, body).unwrap();
}

#[test]
fn create_table_and_concern_custom_validations_compile_across_web_fragment_and_pack() {
    let app = make_temp_dir("frag_pack");
    write_file(&app, "app/models/shared.rbst", r##"fragment dsl: :web do
  create_table :ledgers do |t|
    t.string :title, null: false
    t.decimal :budget, precision: 10, scale: 2, null: false
    t.decimal :amount, precision: 10, scale: 2, null: false
    t.timestamps
  end

  concern :Budgetable do
    def check_budget
      errors.add(:budget, "exceeded") if amount > budget
    end
    validate :check_budget
  end

  model :Ledger, table: :ledgers do
    include :Budgetable
    validates :title, presence: true
  end
end
"##);
    let app_src = r##"application "r1a_frag_pack", version: "0.1.0" do
  set :rust, :none
  database :sqlite, path: ":memory:"
  use_dsl "app/models/shared.rbst"
  pack :billing do
    owns_tables [:invoices]
    create_table :invoices do |t|
      t.string :code, null: false
    end
    model :Invoice, table: :invoices do
      validates :code, presence: true
    end
  end

  params :LedgerInput do
    field :title, :string, in: :json
    field :budget, :string, in: :json
    field :amount, :string, in: :json
  end

  post "/ledgers", params: :LedgerInput do
    l = Ledger.new(id: 0, title: params[:title], budget: params[:budget], amount: params[:amount], created_at: "2026-01-01", updated_at: "2026-01-01")
    if l.invalid?
      return render json: l.errors, status: :unprocessable_entity
    end
    render json: { ok: l.valid?, count: l.errors.count, empty: l.errors.empty?, any: l.errors.any? }
  end
end
"##;
    let cfg = app.join("config/application.rbst");
    write_file(&app, "config/application.rbst", app_src);
    let ir = compile(cfg.to_str().unwrap(), app_src).expect("fragment+pack create_table & concern custom_validations must compile");
    let ledger = ir.sql.models.iter().find(|m| m.name == "Ledger").expect("Ledger model");
    assert!(ledger.custom_validations.iter().any(|cv| cv.method == "check_budget"));
    let files = emit::files(&ir);
    let model_methods = files.get("src/model_methods.rs").map(String::as_str).unwrap_or("");
    assert!(!model_methods.contains("ledger_check_budget"), "custom validator def must be skipped in model_methods.rs");
    let db_rs = files.get("src/db.rs").expect("db.rs");
    assert!(db_rs.contains("__r2r_validate_check_budget"));
    assert!(db_rs.contains("CREATE TABLE IF NOT EXISTS invoices"));
    let _ = std::fs::remove_dir_all(&app);
}

#[test]
fn r1a_axum_validations_live_http_e2e_locked_offline() {
    let app = make_temp_dir("live_app");
    write_file(&app, "app/views/form.html", "<div class=\"form\">{{ error_text }}</div>");
    let app_src = r##"application "r1a_validations_e2e", version: "0.1.0" do
  set :rust, :none
  database :sqlite, path: ":memory:"

  create_table :users do |t|
    t.string :email, null: false
    t.decimal :budget, precision: 10, scale: 2, null: false
    t.decimal :amount, precision: 10, scale: 2, null: false
    t.date :joined_on, null: false
    t.boolean :terms, null: false
    t.timestamps
  end

  model :User, table: :users do
    validates :email, presence: true, format: /\A[^@\s]+@[^@\s]+\.[^@\s]+\z/, uniqueness: { case_sensitive: false }
    validates :terms, acceptance: true

    def check_budget
      errors.add(:budget, "exceeded") if amount > budget
    end

    validate :check_budget
  end

  params :UserInput do
    field :email, :string, in: :json
    field :budget, :string, in: :json
    field :amount, :string, in: :json
    field :joined_on, :string, in: :json
    field :terms, :bool, in: :json
  end

  params :UserUpdateInput do
    field :id, :i64, in: :path
    field :email, :string, in: :json
    field :budget, :string, in: :json
    field :amount, :string, in: :json
    field :joined_on, :string, in: :json
    field :terms, :bool, in: :json
  end

  params :UserForm do
    field :email, :string, in: :form
    field :budget, :string, in: :form
    field :amount, :string, in: :form
    field :joined_on, :string, in: :form
    field :terms, :bool, in: :form
  end

  post "/users", params: :UserInput do
    user = User.new(id: 0, email: params[:email], budget: params[:budget], amount: params[:amount], joined_on: params[:joined_on], terms: params[:terms], created_at: "2026-01-01", updated_at: "2026-01-01")
    if user.invalid?(:create)
      return render json: user.errors, status: :unprocessable_entity
    end
    unless user.unique?
      return render json: user.uniqueness_errors, status: 422
    end
    new_id = User.insert!(email: params[:email], budget: params[:budget], amount: params[:amount], joined_on: params[:joined_on], terms: params[:terms], created_at: "2026-01-01", updated_at: "2026-01-01", returning: :id)
    render json: { id: new_id, email: user.email }, status: :created
  end

  put "/users/:id", params: :UserUpdateInput do
    user = User.new(id: params[:id], email: params[:email], budget: params[:budget], amount: params[:amount], joined_on: params[:joined_on], terms: params[:terms], created_at: "2026-01-01", updated_at: "2026-01-01")
    if user.invalid?(:update)
      return render json: user.errors(:update), status: 422
    end
    unless user.unique?(params[:id])
      return render json: user.uniqueness_errors(params[:id]), status: 422
    end
    render json: { ok: true, id: params[:id] }, status: 200
  end

  post "/users/messages", params: :UserInput do
    user = User.new(id: 0, email: params[:email], budget: params[:budget], amount: params[:amount], joined_on: params[:joined_on], terms: params[:terms], created_at: "2026-01-01", updated_at: "2026-01-01")
    if user.errors.any?
      return render json: { errors: user.errors.full_messages }, status: 422
    end
    render json: { ok: user.valid?(:create), json_str: user.errors.to_json }
  end

  post "/users/form", params: :UserForm do
    user = User.new(id: 0, email: params[:email], budget: params[:budget], amount: params[:amount], joined_on: params[:joined_on], terms: params[:terms], created_at: "2026-01-01", updated_at: "2026-01-01")
    if user.invalid?
      return render :form, status: 422, locals: { error_text: user.errors.to_s }
    end
    render :form, status: 200, locals: { error_text: "ok" }
  end
end
"##;
    let cfg = app.join("config/application.rbst");
    write_file(&app, "config/application.rbst", app_src);
    let ir = compile(cfg.to_str().unwrap(), app_src).expect("compile validation e2e app");
    let mut files = emit::files(&ir);
    let routes_rs = files.get("src/routes.rs").expect("routes.rs");
    for r in &ir.routes {
        let label = format!("{} {}", r.method.as_upper(), r.path);
        assert!(!routes_rs.contains(&format!("into_response(\"{label}\")")), "route fell back to stub: {label}");
    }
    files.get_mut("src/main.rs").unwrap().push_str(LIVE_E2E_TESTS);
    let out_dir = make_temp_dir("emitted_crate");
    for (rel, content) in &files {
        write_file(&out_dir, rel, content);
    }
    let _ = std::fs::remove_dir_all(&app);
    let target_dir = common::shared_emitted_target_dir();
    let out = common::run_cargo_offline_first(
        &["test", "--locked"],
        &out_dir.join("Cargo.toml"),
        Some(&target_dir),
        true,
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    if out.status.success() {
        let _ = std::fs::remove_dir_all(&out_dir);
    }
    assert!(out.status.success(), "r1a axum validations E2E failed:
STDOUT:
{stdout}
STDERR:
{stderr}");
}

const LIVE_E2E_TESTS: &str = r##"
#[cfg(test)]
mod r1a_validations_live {
    use super::*;
    use std::io::{Read as _, Write as _};

    fn raw_req(addr: std::net::SocketAddr, req: &str) -> (u16, String, String) {
        let mut s = std::net::TcpStream::connect(addr).unwrap();
        s.write_all(req.as_bytes()).unwrap();
        let mut buf = Vec::new();
        s.read_to_end(&mut buf).unwrap();
        let raw = String::from_utf8_lossy(&buf).into_owned();
        let (head, body) = raw.split_once("\r\n\r\n").unwrap_or((&raw, ""));
        let st = head.lines().next().unwrap_or("").split_whitespace().nth(1).and_then(|x| x.parse().ok()).unwrap_or(0);
        (st, head.to_ascii_lowercase(), body.to_string())
    }

    fn post_json(addr: std::net::SocketAddr, method: &str, path: &str, json: &str) -> (u16, String, String) {
        let req = format!("{method} {path} HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{json}", json.len());
        raw_req(addr, &req)
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn validation_422_json_uniqueness_and_html_e2e() {
        let mut db = db::open_db().await.unwrap();
        db::run_migrations(&mut db).await.unwrap();
        db::prepare_all_queries(&mut db).await.unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let app = routes::router(std::sync::Arc::new(db));
        tokio::spawn(async move { let _ = axum::serve(listener, app).await; });

        let bad = r#"{"email":"","budget":"100.00","amount":"250.00","joined_on":"2026-01-15","terms":false}"#;
        let (st, head, body) = post_json(addr, "POST", "/users", bad);
        assert_eq!(st, 422, "body={body}");
        assert!(head.contains("content-type: application/json"), "head={head}");
        let v: serde_json::Value = serde_json::from_str(&body).unwrap();
        let errs = v["errors"].as_object().expect("errors object");
        assert!(errs.contains_key("email"), "missing email in {v}");
        assert!(errs.contains_key("terms"), "missing terms in {v}");
        assert!(errs.contains_key("budget"), "missing budget in {v}");

        let good = r#"{"email":"Ada@Example.com","budget":"100.00","amount":"50.00","joined_on":"2026-01-15","terms":true}"#;
        let (st, _, body) = post_json(addr, "POST", "/users", good);
        assert_eq!(st, 201, "body={body}");
        let created: serde_json::Value = serde_json::from_str(&body).unwrap();
        let id1 = created["id"].as_i64().unwrap();
        assert_eq!(created["email"].as_str(), Some("Ada@Example.com"));

        let dup = r#"{"email":"ada@example.com","budget":"100.00","amount":"50.00","joined_on":"2026-01-15","terms":true}"#;
        let (st, head, body) = post_json(addr, "POST", "/users", dup);
        assert_eq!(st, 422, "body={body}");
        assert!(head.contains("content-type: application/json"), "head={head}");
        assert_eq!(body, r#"{"errors":{"email":["has already been taken"]}}"#);

        let (st, _, body) = post_json(addr, "PUT", &format!("/users/{id1}"), dup);
        assert_eq!(st, 200, "self update unique?(id) must pass: {body}");

        let (st, _, body) = post_json(addr, "POST", "/users/messages", bad);
        assert_eq!(st, 422, "body={body}");
        let mv: serde_json::Value = serde_json::from_str(&body).unwrap();
        let msgs = mv["errors"].as_array().expect("full_messages array");
        assert!(msgs.iter().any(|m| m.as_str().is_some_and(|s| s.contains("Email"))));
        assert!(msgs.iter().any(|m| m.as_str().is_some_and(|s| s.contains("Budget exceeded"))));

        let bad_form = "email=&budget=100.00&amount=250.00&joined_on=2026-01-15&terms=false";
        let req = format!("POST /users/form HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{bad_form}", bad_form.len());
        let (st, head, body) = raw_req(addr, &req);
        assert_eq!(st, 422, "body={body}");
        assert!(head.contains("content-type: text/html"), "head={head}");
        assert!(body.contains("Budget exceeded"), "html={body}");
        assert!(body.contains("Terms"), "html={body}");

        let good_form = "email=grace%40example.com&budget=100.00&amount=20.00&joined_on=2026-01-15&terms=true";
        let req = format!("POST /users/form HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{good_form}", good_form.len());
        let (st, _, body) = raw_req(addr, &req);
        assert_eq!(st, 200, "body={body}");
        assert!(body.contains(">ok<"), "html={body}");
    }
}
"##;
