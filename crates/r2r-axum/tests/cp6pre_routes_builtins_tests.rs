//! CP6-Pre Stage 3 tests: route/resource options, controller builtins, negative diagnostics,
//! zero-bloat checks, and a live `-Dwarnings --locked --offline` Axum + SQLite + r2r-html oracle.

use crate::common;

use r2r_axum::ir_cp5c::RouteCache;
use r2r_axum::{compile, emit, HttpMethod};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

static TMP_COUNTER: AtomicUsize = AtomicUsize::new(0);

fn make_temp_dir(prefix: &str) -> PathBuf {
    let id = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("r2r_axum_cp6pre_s3_{prefix}_{}_{}", std::process::id(), id));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn write_file(root: &Path, rel: &str, body: &str) {
    let full = root.join(rel);
    if let Some(parent) = full.parent() {
        std::fs::create_dir_all(parent).unwrap();
    }
    std::fs::write(full, body).unwrap();
}

fn err_code(src: &str) -> String {
    let err = compile("neg.rbst", src).expect_err("expected compile error");
    err.diagnostics
        .first()
        .and_then(|d| d.code.clone())
        .unwrap_or_else(|| err.to_string())
}

#[test]
fn routes_and_resources_options_parse_and_lower_cleanly() {
    let src = r##"
application "route_opts" do
  controller :"Accounts::Users" do
    def index
      text("acct-users")
    end
  end
  controller :Bots do
    before_action :authenticate
    def authenticate
      text("auth")
    end
    def index
      text("bots")
    end
    def new
      text("new-bot")
    end
    def clear
      head :no_content
    end
  end
  controller :PushSubscriptions do
    def test_notification
      text("pushed")
    end
  end
  controller :Keys do
    def update
      text("rotated")
    end
  end

  scope path: "account", as: :account, module: "accounts" do
    get "/users", controller: "Users", action: :index, cache: :private
  end
  put "/account/bots/:bot_id/key", controller: "Keys", action: :update, also: [:patch], cache: :private, description: "Rotate key"
  resources :bots, only: [:index, :new], model: :User, cache: { index: :private }, skip: { new: [:authenticate] }, description: { index: "Chat bots", new: "New bot" } do
    collection do
      delete :clear, description: "Clear bots", skip: [:authenticate], also: [:post]
    end
  end
  resources :push_subscriptions, only: [] do
    resources :test_notifications, only: [:create], controller: "PushSubscriptions", actions: { create: :test_notification }, description: "Test push"
  end
end
"##;
    let ir = compile("routes.rbst", src).expect("routes must compile");
    let acct = ir.routes.iter().find(|r| r.method == HttpMethod::Get && r.path == "/account/users").expect("scoped route");
    assert_eq!(acct.cache, RouteCache::Private);
    assert!(acct.body_source.contains("acct-users"));

    let key_put = ir.routes.iter().find(|r| r.method == HttpMethod::Put && r.path == "/account/bots/:bot_id/key").expect("PUT key");
    let key_patch = ir.routes.iter().find(|r| r.method == HttpMethod::Patch && r.path == "/account/bots/:bot_id/key").expect("PATCH key");
    assert_eq!(key_put.cache, RouteCache::Private);
    assert_eq!(key_patch.cache, RouteCache::Private);
    assert_eq!(key_put.description.as_deref(), Some("Rotate key"));
    assert_eq!(key_patch.description.as_deref(), Some("Rotate key"));

    let bots_idx = ir.routes.iter().find(|r| r.method == HttpMethod::Get && r.path == "/bots").expect("bots index");
    assert_eq!(bots_idx.cache, RouteCache::Private);
    assert_eq!(bots_idx.description.as_deref(), Some("Chat bots"));
    assert!(bots_idx.skip_actions.is_empty());

    let bots_new = ir.routes.iter().find(|r| r.method == HttpMethod::Get && r.path == "/bots/new").expect("bots new");
    assert_eq!(bots_new.cache, RouteCache::None);
    assert_eq!(bots_new.description.as_deref(), Some("New bot"));
    assert_eq!(bots_new.skip_actions, vec!["authenticate".to_string()]);

    let clear_del = ir.routes.iter().find(|r| r.method == HttpMethod::Delete && r.path == "/bots/clear").expect("collection delete");
    let clear_post = ir.routes.iter().find(|r| r.method == HttpMethod::Post && r.path == "/bots/clear").expect("collection also post");
    assert_eq!(clear_del.description.as_deref(), Some("Clear bots"));
    assert_eq!(clear_del.skip_actions, vec!["authenticate".to_string()]);
    assert_eq!(clear_post.skip_actions, vec!["authenticate".to_string()]);

    let push = ir.routes.iter().find(|r| r.method == HttpMethod::Post && r.path == "/push_subscriptions/:push_subscription_id/test_notifications").expect("nested actions override");
    assert_eq!(push.description.as_deref(), Some("Test push"));
    assert!(push.body_source.contains("pushed"));
}

#[test]
fn negative_route_and_resource_diagnostics_fail_closed() {
    let bad_cache = r##"
application "neg_cache" do
  controller :Rooms do
    def show
      text("ok")
    end
  end
  get "/rooms/:id", controller: "Rooms", action: :show, cache: :public
end
"##;
    assert_eq!(err_code(bad_cache), "E-CP5C-CACHE");

    let bad_res_cache = r##"
application "neg_res_cache" do
  controller :Rooms do
    def index
      text("ok")
    end
  end
  resources :rooms, only: [:index], cache: { index: :public }
end
"##;
    assert_eq!(err_code(bad_res_cache), "E-CP5C-CACHE");

    let bad_also = r##"
application "neg_also" do
  controller :Rooms do
    def update
      text("ok")
    end
  end
  put "/rooms/:id", controller: "Rooms", action: :update, also: [:bogus]
end
"##;
    assert_eq!(err_code(bad_also), "E-AXUM-ROUTE");

    let bad_model = r##"
application "neg_model" do
  controller :Bots do
    def index
      text("ok")
    end
  end
  resources :bots, only: [:index], model: :lowercase_bad
end
"##;
    assert_eq!(err_code(bad_model), "E-AXUM-CTRL");

    let bad_actions = r##"
application "neg_actions" do
  controller :Bots do
    def index
      text("ok")
    end
  end
  resources :bots, only: [:index], actions: { bogus: :index }
end
"##;
    assert_eq!(err_code(bad_actions), "E-AXUM-CTRL");

    let bad_skip = r##"
application "neg_skip" do
  controller :Bots do
    def index
      text("ok")
    end
  end
  resources :bots, only: [:index], skip: { bogus: [:auth] }
end
"##;
    assert_eq!(err_code(bad_skip), "E-AXUM-CTRL");

    let bad_coll = r##"
application "neg_coll" do
  controller :Bots do
    def clear
      text("ok")
    end
  end
  resources :bots, only: [] do
    collection do
      delete :clear, bogus_opt: true
    end
  end
end
"##;
    assert_eq!(err_code(bad_coll), "E-AXUM-CTRL");
}

#[test]
fn zero_bloat_when_urlsafe_base64_unused() {
    let src = r##"
application "lean_app" do
  get "/ping" do
    headers "X-Ping" => "pong"
    text("ok", status: 200)
  end
end
"##;
    let ir = compile("lean.rbst", src).unwrap();
    let files = emit::files(&ir);
    let cargo = files.get("Cargo.toml").unwrap();
    assert!(!cargo.contains("ring ="), "Cargo.toml should not pull ring without urlsafe_base64/crypto:\n{cargo}");
}

#[test]
fn live_oracle_routes_options_and_builtins_compile_and_pass() {
    let app = make_temp_dir("oracle_src");
    write_file(&app, "db/migrate/001_init.sql", r##"
CREATE TABLE IF NOT EXISTS cards (id INTEGER PRIMARY KEY, title TEXT NOT NULL, active INTEGER NOT NULL DEFAULT 0);
"##);
    write_file(&app, "db/schema.rbst", r##"
schema version: 1 do
  table :cards do
    column :id, :i64, primary_key: true
    column :title, :string, null: false
    column :active, :bool, null: false, default: false
  end
end
"##);
    write_file(&app, "app/models/card.rbst", r##"
model :Card do
  record :CardRow do
    field :id, :i64
    field :title, :string
    field :active, :bool
    def dom_id = "card_#{id}"
    def badge_label = active ? "ACTIVE" : "IDLE"
  end
  query :get_card, args: { id: :i64 }, returns: :CardRow, sql: "SELECT id, title, active FROM cards WHERE id = :id"
  query :list_cards, returns: list(:CardRow), sql: "SELECT id, title, active FROM cards ORDER BY id ASC"
end
"##);
    write_file(&app, "config/application.rbst", r##"
application "cp6pre_routes_oracle" do
  set :rust, :none
  database :sqlite, path: "oracle.sqlite3", env: "DATABASE_PATH", pool: 2
  migrations "db/migrate"
  setting :storage, env: "CP6_S3_STORAGE", default: "/var/data/store"
  setting :rate_limit, env: "CP6_S3_RATE_LIMIT", type: :i64, default: 75
  setting :debug_mode, env: "CP6_S3_DEBUG", type: :bool, default: true

  view :card, locals: [:dom_id, :badge_label, :title, :extra], template: "<div id=\"{{ dom_id }}\" data-badge=\"{{ badge_label }}\">{{ title }}|{{ extra }}</div>"
  partial :item, locals: [:dom_id, :badge_label, :title], template: "<span id=\"{{ dom_id }}\">{{ badge_label }}:{{ title }}</span>"

  controller :"Accounts::Users" do
    def index
      text("accounts-users-ok")
    end
  end

  controller :Bots do
    before_action :authenticate
    def authenticate
      return text("auth-required", status: 401) if request.remote_ip == "198.51.100.9"
    end
    def index
      text("bots-list")
    end
    def new
      text("bots-new-public")
    end
  end

  controller :PushSubscriptions do
    def test_notification
      text("push-test-ok", status: 202)
    end
  end

  controller :Keys do
    def update
      text("key-rotated")
    end
  end

  controller :Builtins do
    def settings_info
      render json: { storage: setting(:storage), rate_limit: setting(:rate_limit), debug_mode: setting(:debug_mode) }
    end
    def probe
      headers "X-Was-Head" => "yes" if request.head?
      render json: { ip: request.remote_ip, is_get: request.get?, is_head: request.head?, query: request_query }
    end
    def tokens
      render json: { a: urlsafe_base64(16), b: urlsafe_base64(16), enc: urlsafe_base64("hello/world") }
    end
    def cards_json
      cards = db.list_cards
      items = cards.map { |c| json_object("id" => c.id, "title" => c.title) }
      headers "X-Custom" => "yes", "X-Count" => "2"
      text(json_array(items), content_type: "application/json; charset=utf-8")
    end
    def card_view
      row = db.get_card(id: 1)
      render :card, from: row, locals: { extra: "ok" }
    end
    def card_partial_str
      row = db.get_card(id: 1)
      rendered = render_to_string(partial: :item, from: row)
      text(rendered, content_type: "text/html; charset=utf-8")
    end
    def blocked
      text("blocked", status: 429)
    end
    def nope
      html("<h1>nope</h1>", status: 404, content_type: "text/html; charset=UTF-8")
    end
  end

  scope path: "account", as: :account, module: "accounts" do
    get "/users", controller: "Users", action: :index
  end
  resources :bots, only: [:index, :new], model: :User, cache: { index: :private }, skip: { new: [:authenticate] }, description: { index: "Bots", new: "New bot" }
  resources :push_subscriptions, only: [] do
    resources :test_notifications, only: [:create], controller: "PushSubscriptions", actions: { create: :test_notification }
  end
  put "/account/bots/:bot_id/key", controller: "Keys", action: :update, also: [:patch], cache: :private
  get "/settings", controller: "Builtins", action: :settings_info
  get "/probe", controller: "Builtins", action: :probe, also: [:post]
  get "/tokens", controller: "Builtins", action: :tokens
  get "/cards.json", controller: "Builtins", action: :cards_json
  get "/card", controller: "Builtins", action: :card_view
  get "/card_partial", controller: "Builtins", action: :card_partial_str
  get "/blocked", controller: "Builtins", action: :blocked
  get "/nope", controller: "Builtins", action: :nope
end
"##);

    let spec = app.join("config/application.rbst");
    let source = std::fs::read_to_string(&spec).unwrap();
    let ir = compile(&spec.to_string_lossy(), &source).expect("oracle app must compile");
    let mut files = emit::files(&ir);
    let main_rs = files.get_mut("src/main.rs").unwrap();
    main_rs.push_str(ORACLE_LIVE_TESTS);

    let out_dir = make_temp_dir("oracle_crate");
    for (rel, content) in &files {
        write_file(&out_dir, rel, content);
    }
    let _ = std::fs::remove_dir_all(&app);
    let target_dir = common::shared_emitted_target_dir();
    let test_out = common::run_cargo_offline_first(&["test", "--locked"], &out_dir.join("Cargo.toml"), Some(&target_dir), true);
    let stdout = String::from_utf8_lossy(&test_out.stdout).to_string();
    let stderr = String::from_utf8_lossy(&test_out.stderr).to_string();
    if test_out.status.success() {
        let _ = std::fs::remove_dir_all(&out_dir);
    }
    assert!(
        test_out.status.success(),
        "CP6-Pre Stage 3 oracle crate failed RUSTFLAGS=-Dwarnings cargo test --locked:\nSTDOUT:\n{stdout}\nSTDERR:\n{stderr}"
    );
}

const ORACLE_LIVE_TESTS: &str = r##"
#[cfg(test)]
mod cp6pre_s3_oracle_live {
    use super::*;
    use std::io::{Read, Write};

    async fn http_req(addr: std::net::SocketAddr, method: &str, path: &str, extra_hdrs: &[(&str, &str)]) -> (u16, String, String) {
        let (m, p) = (method.to_string(), path.to_string());
        let hdrs: Vec<(String, String)> = extra_hdrs.iter().map(|(k, v)| ((*k).to_string(), (*v).to_string())).collect();
        tokio::task::spawn_blocking(move || {
            let mut stream = std::net::TcpStream::connect(addr).unwrap();
            let mut req = format!("{m} {p} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n");
            for (k, v) in hdrs { req.push_str(&format!("{k}: {v}\r\n")); }
            req.push_str("\r\n");
            stream.write_all(req.as_bytes()).unwrap();
            let mut buf = Vec::new();
            stream.read_to_end(&mut buf).unwrap();
            let raw = String::from_utf8_lossy(&buf).into_owned();
            let (head, body) = raw.split_once("\r\n\r\n").unwrap_or((&raw, ""));
            let status: u16 = head.lines().next().unwrap_or("").split_whitespace().nth(1).and_then(|s| s.parse().ok()).unwrap_or(0);
            (status, head.to_ascii_lowercase(), body.to_string())
        }).await.unwrap()
    }

    #[tokio::test]
    async fn verifies_all_ten_gaps_end_to_end() {
        let db_path = std::env::temp_dir().join(format!("cp6pre_s3_live_{}.sqlite3", std::process::id()));
        let _ = std::fs::remove_file(&db_path);
        let db_path_str = db_path.to_string_lossy().into_owned();
        let mut db = db::open_db_at(&db_path_str, 2).expect("open sqlite");
        db::run_migrations(&mut db).await.expect("migrate sqlite");
        {
            let conn = rusqlite::Connection::open(&db_path_str).expect("seed conn");
            conn.execute("INSERT INTO cards (id, title, active) VALUES (1, 'Alpha', 1), (2, 'Beta', 0)", []).unwrap();
        }
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let app = routes::router(std::sync::Arc::new(db));
        tokio::spawn(async move { let _ = axum::serve(listener, app).await; });

        let (st, _, body) = http_req(addr, "GET", "/account/users", &[]).await;
        assert_eq!((st, body.as_str()), (200, "accounts-users-ok"));

        let (st_put, _, b_put) = http_req(addr, "PUT", "/account/bots/7/key", &[]).await;
        let (st_patch, _, b_patch) = http_req(addr, "PATCH", "/account/bots/7/key", &[]).await;
        assert_eq!((st_put, b_put.as_str()), (200, "key-rotated"));
        assert_eq!((st_patch, b_patch.as_str()), (200, "key-rotated"));

        let (st_bots_denied, _, _) = http_req(addr, "GET", "/bots", &[("X-Real-Ip", "198.51.100.9")]).await;
        assert_eq!(st_bots_denied, 401);
        let (st_bots_new, _, b_bots_new) = http_req(addr, "GET", "/bots/new", &[("X-Real-Ip", "198.51.100.9")]).await;
        assert_eq!((st_bots_new, b_bots_new.as_str()), (200, "bots-new-public"));

        let (st_push, _, b_push) = http_req(addr, "POST", "/push_subscriptions/9/test_notifications", &[]).await;
        assert_eq!((st_push, b_push.as_str()), (202, "push-test-ok"));

        let (st_set, _, b_set) = http_req(addr, "GET", "/settings", &[]).await;
        assert_eq!(st_set, 200);
        let sv: serde_json::Value = serde_json::from_str(&b_set).unwrap();
        assert_eq!(sv["storage"], "/var/data/store");
        assert_eq!(sv["rate_limit"], 75);
        assert_eq!(sv["debug_mode"], true);

        let (st_p1, _, b_p1) = http_req(addr, "GET", "/probe?a=1&b=two", &[("X-Real-Ip", "203.0.113.42")]).await;
        assert_eq!(st_p1, 200);
        let p1: serde_json::Value = serde_json::from_str(&b_p1).unwrap();
        assert_eq!(p1["ip"], "203.0.113.42");
        assert_eq!(p1["is_get"], true);
        assert_eq!(p1["is_head"], false);
        assert_eq!(p1["query"], "a=1&b=two");

        let (st_ph, h_ph, _) = http_req(addr, "HEAD", "/probe?h=1", &[]).await;
        assert_eq!(st_ph, 200);
        assert!(h_ph.contains("x-was-head: yes"), "{h_ph}");

        let (st_pp, _, b_pp) = http_req(addr, "POST", "/probe?z=9", &[]).await;
        assert_eq!(st_pp, 200);
        let pp: serde_json::Value = serde_json::from_str(&b_pp).unwrap();
        assert_eq!(pp["is_get"], false);
        assert_eq!(pp["is_head"], false);
        assert_eq!(pp["query"], "z=9");

        let (st_tok, _, b_tok) = http_req(addr, "GET", "/tokens", &[]).await;
        assert_eq!(st_tok, 200);
        let tv: serde_json::Value = serde_json::from_str(&b_tok).unwrap();
        let ta = tv["a"].as_str().unwrap();
        let tb = tv["b"].as_str().unwrap();
        assert_eq!(ta.len(), 22);
        assert_ne!(ta, tb);
        assert!(ta.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_'));
        assert_eq!(tv["enc"], "aGVsbG8vd29ybGQ");

        let (st_cj, h_cj, b_cj) = http_req(addr, "GET", "/cards.json", &[]).await;
        assert_eq!(st_cj, 200);
        assert!(h_cj.contains("x-custom: yes"), "{h_cj}");
        assert!(h_cj.contains("x-count: 2"), "{h_cj}");
        let cj: serde_json::Value = serde_json::from_str(&b_cj).unwrap();
        assert_eq!(cj.as_array().unwrap().len(), 2);
        assert_eq!(cj[0]["title"], "Alpha");
        assert_eq!(cj[1]["title"], "Beta");

        let (st_cv, _, b_cv) = http_req(addr, "GET", "/card", &[]).await;
        assert_eq!(st_cv, 200);
        assert!(b_cv.contains("id=\"card_1\""), "{b_cv}");
        assert!(b_cv.contains("data-badge=\"ACTIVE\""), "{b_cv}");
        assert!(b_cv.contains("Alpha|ok"), "{b_cv}");

        let (st_cp, _, b_cp) = http_req(addr, "GET", "/card_partial", &[]).await;
        assert_eq!(st_cp, 200);
        assert!(b_cp.contains("<span id=\"card_1\">ACTIVE:Alpha</span>"), "{b_cp}");

        let (st_blk, _, b_blk) = http_req(addr, "GET", "/blocked", &[]).await;
        assert_eq!((st_blk, b_blk.as_str()), (429, "blocked"));

        let (st_404, h_404, b_404) = http_req(addr, "GET", "/nope", &[]).await;
        assert_eq!((st_404, b_404.as_str()), (404, "<h1>nope</h1>"));
        assert!(h_404.contains("content-type: text/html; charset=utf-8"), "{h_404}");

        let _ = std::fs::remove_file(&db_path);
    }
}
"##;
