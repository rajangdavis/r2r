//! CP6-Pre Stage 2 tests: typed Ruby* helpers, bare `app/models/` auto-discovery,
//! record hydration/methods in routes & views, zero-bloat, and a live `--locked` oracle.

use crate::common;

use r2r_axum::{compile, emit};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

static TMP_COUNTER: AtomicUsize = AtomicUsize::new(0);

fn make_temp_dir(prefix: &str) -> PathBuf {
    let id = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("r2r_axum_cp6pre_{prefix}_{}_{}", std::process::id(), id));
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
fn helper_negative_diagnostics_fail_closed() {
    let dup = r##"
application "dup_helper" do
  helper :greet, args: [:string], returns: :string do |x| x end
  helper :greet, args: [:string], returns: :string do |x| x end
end
"##;
    assert_eq!(err_code(dup), "E-AXUM-HELPER");

    let arity = r##"
application "bad_arity" do
  helper :pair, args: [:string, :string], returns: :string do |only_one| only_one end
end
"##;
    assert_eq!(err_code(arity), "E-AXUM-HELPER");

    let bad_arg_ty = r##"
application "bad_arg_ty" do
  helper :bad, args: [:widget], returns: :string do |x| x end
end
"##;
    assert_eq!(err_code(bad_arg_ty), "E-AXUM-HELPER");

    let bad_ret_ty = r##"
application "bad_ret_ty" do
  helper :bad, args: [:string], returns: :bogus do |x| x end
end
"##;
    assert_eq!(err_code(bad_ret_ty), "E-AXUM-HELPER");

    let compile_err = r##"
application "bad_body" do
  helper :bad, args: [:string], returns: :string do |x| missing_var end
end
"##;
    assert_eq!(err_code(compile_err), "E-AXUM-HELPER");

    let fallible = r##"
application "fallible_helper" do
  helper :boom, args: [:string], returns: :string do |x|
    raise "nope"
  end
end
"##;
    assert_eq!(err_code(fallible), "E-AXUM-HELPER");
}

#[test]
fn zero_bloat_for_plain_and_non_regex_helper_apps() {
    let plain = compile("plain.rbst", "application \"plain\" do\n  get \"/\" do\n    text \"ok\"\n  end\nend\n")
        .expect("plain app must compile");
    let plain_files = emit::files(&plain);
    assert!(!plain_files.contains_key("src/helpers.rs"), "plain app must not emit src/helpers.rs");
    assert!(!plain_files["src/main.rs"].contains("mod helpers;"));
    assert!(!plain_files["Cargo.toml"].contains("regex"), "plain app must not add regex dep");

    let no_regex = compile("no_re.rbst", r##"
application "no_re" do
  helper :is_img, args: [:string], returns: :bool do |ct|
    ["image/png", "image/webp"].include?(ct)
  end
  get "/check" do
    render json: { ok: is_img("image/png") }
  end
end
"##).expect("non-regex helper app must compile");
    let nr_files = emit::files(&no_regex);
    assert!(nr_files.contains_key("src/helpers.rs"));
    assert!(nr_files["src/main.rs"].contains("mod helpers;"));
    assert!(!nr_files["Cargo.toml"].contains("regex"), "non-regex helper must not add regex dep");
}

#[test]
fn bare_model_files_and_controller_concern_helpers_autoload() {
    let app = make_temp_dir("convention");
    std::fs::create_dir_all(app.join("db/migrate")).unwrap();
    write_file(&app, "config/application.rbst", r##"
application "conv_lift" do
  set :rust, :none
  database :sqlite, path: "conv.sqlite3", env: "DATABASE_PATH", pool: 2
  migrations "db/migrate"
end
"##);
    write_file(&app, "db/schema.rbst", r##"
schema version: 1 do
  table :messages do
    column :id, :i64, primary_key: true
    column :body, :text, null: false
  end
end
"##);
    write_file(&app, "app/models/concerns/named.rbst", r##"
concern :Named do
  scope :ordered, -> { order(id: :asc) }
end
"##);
    write_file(&app, "app/models/message.rbst", r##"
model :Message do
  include :Named
  record :MessageItem do
    field :id, :i64
    field :body, :string
    def preview = "#{id}: #{body}"
  end
end
"##);
    write_file(&app, "app/controllers/concerns/allow_browser.rbst", r##"
concern :AllowBrowser do
  helper :pwa_browser, args: [:string], returns: :string do |agent|
    return "Chrome" if agent.include?("Chrome/") && agent.match?(/\bChrome\//)
    ""
  end
end
"##);
    write_file(&app, "app/controllers/home_controller.rbst", r##"
controller do
  include :AllowBrowser
  def index
    render json: { browser: pwa_browser(params[:ua]) }
  end
end
"##);
    write_file(&app, "config/routes.rbst", r##"
fragment dsl: :web do
  get "/", to: "home#index"
end
"##);

    let spec = app.join("config/application.rbst");
    let src = std::fs::read_to_string(&spec).unwrap();
    let ir = compile(&spec.to_string_lossy(), &src).expect("bare models + concern helper must compile");
    assert!(ir.sql.concerns.iter().any(|c| c.name == "Named"));
    assert!(ir.sql.models.iter().any(|m| m.name == "Message"));
    assert!(ir.sql.records.iter().any(|r| r.name == "MessageItem"));
    assert!(ir.cp5c.helpers.iter().any(|h| h.name == "pwa_browser"));
    let files = emit::files(&ir);
    assert!(files.contains_key("src/helpers.rs"));
    assert!(files["Cargo.toml"].contains("regex = \"1\""));
    let _ = std::fs::remove_dir_all(&app);
}

#[test]
fn live_axum_sqlite_html_helpers_and_hydration_oracle() {
    let app = make_temp_dir("oracle_app");
    write_file(&app, "db/migrate/001_init.sql", r##"
CREATE TABLE IF NOT EXISTS rooms (id INTEGER PRIMARY KEY, name TEXT NOT NULL, kind TEXT NOT NULL, unread INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS messages (id INTEGER PRIMARY KEY, body TEXT NOT NULL, has_boosts INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS boosts (id INTEGER PRIMARY KEY, message_id INTEGER NOT NULL, booster_name TEXT NOT NULL, content TEXT NOT NULL);
"##);
    write_file(&app, "db/schema.rbst", r##"
schema version: 1 do
  table :rooms do
    column :id, :i64, primary_key: true
    column :name, :string, null: false
    column :kind, :string, null: false
    column :unread, :bool, null: false, default: false
  end
  table :messages do
    column :id, :i64, primary_key: true
    column :body, :text, null: false
    column :has_boosts, :bool, null: false, default: false
  end
  table :boosts do
    column :id, :i64, primary_key: true
    column :message_id, :i64, null: false
    column :booster_name, :string, null: false
    column :content, :string, null: false
  end
end
"##);
    write_file(&app, "app/models/concerns/named.rbst", r##"
concern :Named do
  scope :ordered, -> { order(id: :asc) }
end
"##);
    write_file(&app, "app/models/message.rbst", r##"
model :Message do
  include :Named

  record :BoostRow do
    field :id, :i64
    field :booster_name, :string
    field :content, :string
    def label = "#{booster_name} boosted #{content}"
  end

  record :MessageRow do
    field :id, :i64
    field :body, :string
    field :has_boosts, :bool
    field :boosts, list(:BoostRow), from: :message_boosts, only_if: :has_boosts
  end

  query :message_boosts, args: { id: :i64 }, returns: list(:BoostRow), sql: "SELECT id, booster_name, content FROM boosts WHERE message_id = :id ORDER BY id ASC"
  query :list_messages, returns: list(:MessageRow), sql: "SELECT id, body, has_boosts FROM messages ORDER BY id ASC"
  query :get_message, args: { id: :i64 }, returns: :MessageRow, sql: "SELECT id, body, has_boosts FROM messages WHERE id = :id"
  query :get_boost, args: { id: :i64 }, returns: :BoostRow, sql: "SELECT id, booster_name, content FROM boosts WHERE id = :id"
end
"##);
    write_file(&app, "app/models/room.rbst", r##"
model :Room do
  include :Named

  record :SidebarRoom do
    field :id, :i64
    field :name, :string
    field :kind, :string
    field :unread, :bool

    def class_names
      if unread
        "align-center gap room btn txt-nowrap unread"
      else
        "align-center gap room btn txt-nowrap"
      end
    end

    def dom_id = "list_rooms_#{kind}_#{id}"
  end

  query :list_sidebar_rooms, returns: list(:SidebarRoom), sql: "SELECT id, name, kind, unread FROM rooms ORDER BY id ASC"
  query :get_sidebar_room, args: { id: :i64 }, returns: :SidebarRoom, sql: "SELECT id, name, kind, unread FROM rooms WHERE id = :id"
end
"##);
    write_file(&app, "app/controllers/concerns/allow_browser.rbst", r##"
concern :AllowBrowser do
  helper :pwa_os, args: [:string], returns: :string do |agent|
    return "Windows" if agent.include?("(Windows") || pwa_browser(agent) == "Edge"
    return "macOS" if agent.include?("(Macintosh")
    ""
  end

  helper :pwa_browser, args: [:string], returns: :string do |agent|
    return "Edge" if agent.include?("Edge/") && agent.match?(/Edge\/[0-9.]+\s*\z/)
    return "Chrome" if (agent.include?("Chrome/") && agent.match?(/\bChrome\//)) || (agent.include?("CriOS/") && agent.match?(/\bCriOS\//))
    return "Safari" if agent.include?("AppleWebKit")
    return "Firefox" if agent.include?("Firefox/") && agent.match?(/\bFirefox\//)
    ""
  end
end
"##);
    write_file(&app, "config/application.rbst", r##"
application "campfire_lift_oracle" do
  set :rust, :none
  database :sqlite, path: "oracle.sqlite3", env: "DATABASE_PATH", pool: 2
  migrations "db/migrate"

  helper :variable_content_type, args: [:string], returns: :bool do |content_type|
    ["image/png", "image/gif", "image/jpeg", "image/tiff", "image/webp", "image/avif", "image/heic", "image/heif"].include?(content_type)
  end

  helper :variant_filename, args: [:string, :string], returns: :string do |filename, format|
    base = filename.sub(/\.[^.]+\z/, "")
    base.empty? ? "#{filename}.#{format}" : "#{base}.#{format}"
  end

  helper :bot_key_param, args: [:string], returns: :string? do |query|
    query.split("&").each do |part|
      return part.delete_prefix("bot_key=") if part.start_with?("bot_key=")
    end
    nil
  end

  helper :autocomplete_term, args: [:string?, :string?], returns: :string do |filter, query|
    text = filter.to_s
    text.empty? ? query.to_s : text
  end

  view :summary, locals: [:room, :boost], template: "<div id=\"{{ room.dom_id }}\" class=\"{{ room.class_names }}\">{{ boost.label }}</div>"
  view :sidebar, locals: [:rooms], template: "<ul>{% for room in rooms %}<li id=\"{{ room.dom_id }}\" class=\"{{ room.class_names }}\">{{ room.name }}</li>{% endfor %}</ul>"
  view :boosts, locals: [:boosts], template: "<section>{% for boost in boosts %}<span>{{ boost.label }}</span>{% endfor %}</section>"

  get "/messages" do
    msgs = db.list_messages
    render json: { messages: msgs }
  end

  get "/sidebar" do
    rooms = db.list_sidebar_rooms
    render html: :sidebar, locals: { rooms: rooms }
  end

  get "/boosts" do
    msg = db.get_message(id: 1)
    render html: :boosts, locals: { boosts: msg.boosts }
  end

  get "/summary" do
    room = db.get_sidebar_room(id: 1)
    boost = db.get_boost(id: 1)
    render html: :summary, locals: { room: room, boost: boost }
  end

  get "/helpers" do
    render json: {
      browser: pwa_browser(params[:ua]),
      os: pwa_os(params[:ua]),
      variant: variant_filename(params[:file], params[:fmt]),
      bot_key: bot_key_param(params[:qs]),
      term: autocomplete_term(params[:filter], params[:query]),
      variable_img: variable_content_type(params[:ct])
    }
  end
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
        "CP6-Pre oracle crate failed RUSTFLAGS=-Dwarnings cargo test --locked:\nSTDOUT:\n{stdout}\nSTDERR:\n{stderr}"
    );
}

const ORACLE_LIVE_TESTS: &str = r##"
#[cfg(test)]
mod cp6pre_oracle_live {
    use super::*;
    use std::io::{Read, Write};

    async fn http_get(addr: std::net::SocketAddr, path: &str) -> (u16, String) {
        let p = path.to_string();
        tokio::task::spawn_blocking(move || {
            let mut stream = std::net::TcpStream::connect(addr).unwrap();
            let req = format!("GET {p} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
            stream.write_all(req.as_bytes()).unwrap();
            let mut buf = Vec::new();
            stream.read_to_end(&mut buf).unwrap();
            let raw = String::from_utf8_lossy(&buf).into_owned();
            let (head, body) = raw.split_once("\r\n\r\n").unwrap_or((&raw, ""));
            let status: u16 = head.lines().next().unwrap_or("").split_whitespace().nth(1).and_then(|s| s.parse().ok()).unwrap_or(0);
            (status, body.to_string())
        }).await.unwrap()
    }

    #[tokio::test]
    async fn verifies_hydration_views_and_helpers_end_to_end() {
        let db_path = std::env::temp_dir().join(format!("cp6pre_live_{}.sqlite3", std::process::id()));
        let _ = std::fs::remove_file(&db_path);
        let db_path_str = db_path.to_string_lossy().into_owned();
        let mut db = db::open_db_at(&db_path_str, 2).expect("open sqlite");
        db::run_migrations(&mut db).await.expect("migrate sqlite");
        {
            let conn = rusqlite::Connection::open(&db_path_str).expect("seed conn");
            conn.execute("INSERT INTO rooms (id, name, kind, unread) VALUES (1, 'General', 'open', 1)", []).unwrap();
            conn.execute("INSERT INTO messages (id, body, has_boosts) VALUES (1, 'hello', 1), (2, 'muted', 0)", []).unwrap();
            conn.execute("INSERT INTO boosts (id, message_id, booster_name, content) VALUES (1, 1, 'Alice', 'rocket'), (2, 2, 'Ghost', 'ignored')", []).unwrap();
        }
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let app = routes::router(std::sync::Arc::new(db));
        tokio::spawn(async move { let _ = axum::serve(listener, app).await; });

        let (st, body) = http_get(addr, "/messages").await;
        assert_eq!(st, 200, "GET /messages failed: {body}");
        let v: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(v["messages"][0]["boosts"][0]["label"], "Alice boosted rocket");
        assert_eq!(v["messages"][1]["boosts"].as_array().unwrap().len(), 0);

        let (st_sum, html_sum) = http_get(addr, "/summary").await;
        assert_eq!(st_sum, 200);
        assert!(html_sum.contains("align-center gap room btn txt-nowrap unread"), "{html_sum}");
        assert!(html_sum.contains("list_rooms_open_1"), "{html_sum}");
        assert!(html_sum.contains("Alice boosted rocket"), "{html_sum}");

        let (st_sb, html_sb) = http_get(addr, "/sidebar").await;
        assert_eq!(st_sb, 200);
        assert!(html_sb.contains("align-center gap room btn txt-nowrap unread"), "{html_sb}");
        assert!(html_sb.contains("list_rooms_open_1"), "{html_sb}");

        let (st_b, html_b) = http_get(addr, "/boosts").await;
        assert_eq!(st_b, 200);
        assert!(html_b.contains("Alice boosted rocket"), "{html_b}");

        let (st_h1, b1) = http_get(addr, "/helpers?ua=Mozilla/5.0+(Macintosh)+Chrome/120.0&file=photo.png&fmt=webp&qs=a%3D1%26bot_key%3D42-xyz%26b%3D2&query=alice&ct=image/png").await;
        assert_eq!(st_h1, 200, "{b1}");
        let h1: serde_json::Value = serde_json::from_str(&b1).unwrap();
        assert_eq!(h1["browser"], "Chrome");
        assert_eq!(h1["os"], "macOS");
        assert_eq!(h1["variant"], "photo.webp");
        assert_eq!(h1["bot_key"], "42-xyz");
        assert_eq!(h1["term"], "alice");
        assert_eq!(h1["variable_img"], true);

        let (st_h2, b2) = http_get(addr, "/helpers?ua=Mozilla/5.0+(iPhone)+AppleWebKit/605&file=README&fmt=webp&qs=a%3D1&filter=bob&query=alice&ct=application/pdf").await;
        assert_eq!(st_h2, 200, "{b2}");
        let h2: serde_json::Value = serde_json::from_str(&b2).unwrap();
        assert_eq!(h2["browser"], "Safari");
        assert_eq!(h2["os"], "");
        assert_eq!(h2["variant"], "README.webp");
        assert!(h2["bot_key"].is_null());
        assert_eq!(h2["term"], "bob");
        assert_eq!(h2["variable_img"], false);

        let (st_h3, b3) = http_get(addr, "/helpers?ua=Mozilla/5.0+(X11;+Linux)+Firefox/124.0&file=a.b.jpg&fmt=avif&qs=k%3D1&query=ok&ct=image/webp").await;
        assert_eq!(st_h3, 200, "{b3}");
        let h3: serde_json::Value = serde_json::from_str(&b3).unwrap();
        assert_eq!(h3["browser"], "Firefox");
        assert_eq!(h3["os"], "");
        assert_eq!(h3["variant"], "a.b.avif");
        assert_eq!(h3["variable_img"], true);

        let _ = std::fs::remove_file(&db_path);
    }
}
"##;
