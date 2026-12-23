//! CP6 Step 1 tests: controller/concern parameterized & expression `def` expansion,
//! `render json:` + `content_type:`, dynamic `head(status)`, `.first`/`.last` + `&.field`,
//! and live `-Dwarnings --locked --offline` Axum SQLite & web HTTP law oracles.

use crate::common;

use r2r_axum::{compile, emit};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

static TMP_COUNTER: AtomicUsize = AtomicUsize::new(0);

fn make_temp_dir(prefix: &str) -> PathBuf {
    let id = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("r2r_axum_cp6_ergo_{prefix}_{}_{}", std::process::id(), id));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn write_file(root: &Path, rel: &str, body: &str) {
    let full = root.join(rel);
    if let Some(parent) = full.parent() { std::fs::create_dir_all(parent).unwrap(); }
    std::fs::write(full, body).unwrap();
}

#[test]
fn cp6_controller_ergonomics_live_oracle() {
    let app = make_temp_dir("oracle_src");
    write_file(&app, "db/migrate/001_init.sql", r##"
CREATE TABLE IF NOT EXISTS items (id INTEGER PRIMARY KEY, name TEXT NOT NULL, note TEXT);
INSERT OR IGNORE INTO items (id, name, note) VALUES (10, 'alpha', 'first-note');
INSERT OR IGNORE INTO items (id, name, note) VALUES (25, 'beta', NULL);
"##);
    write_file(&app, "db/schema.rbst", r##"
schema version: 1 do
  table :items do
    column :id, :i64, primary_key: true
    column :name, :string, null: false
    column :note, :string, null: true
  end
end
"##);
    write_file(&app, "app/models/item.rbst", r##"
model :Item do
  record :ItemRow do
    field :id, :i64
    field :name, :string
    field :note, :string, optional: true
  end
  query :list_items_after, args: { min_id: :i64 }, returns: list(:ItemRow), sql: "SELECT id, name, note FROM items WHERE id > :min_id ORDER BY id ASC"
end
"##);
    write_file(&app, "app/controllers/concerns/ergo_helpers.rbst", r##"
concern :ErgoHelpers do
  def not_found
    head :not_found
  end

  def account_body_class(admin)
    admin ? "admin-chrome" : "member-chrome"
  end

  def render_custom(label, code)
    msg = "custom:#{label}"
    render plain: msg, status: code
  end

  def compute_tag(a, b)
    tmp = "#{a}-#{b}"
    "tag:#{tmp}"
  end

  def item_payload(m)
    { id: m.id, meta: { name: m.name } }
  end
end
"##);
    write_file(&app, "app/controllers/items_controller.rbst", r##"
controller do
  include :ErgoHelpers

  params :guard_show, :GuardParams
  params :index, :ListParams
  params :bounds, :ListParams
  params :status_probe, :StatusParams

  def guard_show
    return not_found if params[:missing] == 1
    cls = account_body_class(params[:admin] == 1)
    render json: { body_class: cls }
  end

  def custom_resp
    render_custom("ok", 201)
  end

  def hygienic_tag
    tmp = "caller-safe"
    tag = compute_tag("left", "right")
    render json: { tmp: tmp, tag: tag }
  end

  def index
    items = db.list_items_after(min_id: params[:min_id])
    render json: items.map { |m| item_payload(m) }, content_type: "application/json; charset=utf-8"
  end

  def bounds
    items = db.list_items_after(min_id: params[:min_id])
    render json: {
      first_id: items.first&.id || 0,
      last_id: items.last&.id || 0,
      first_note: items.first&.note || "none",
      last_note: items.last&.note || "none"
    }
  end

  def status_probe
    code = params[:code]
    head(code)
  end
end
"##);
    write_file(&app, "config/routes.rbst", r##"
fragment dsl: :web do
  get "/guard", controller: "Items", action: :guard_show
  get "/custom", controller: "Items", action: :custom_resp
  get "/tag", controller: "Items", action: :hygienic_tag
  get "/items", controller: "Items", action: :index
  get "/bounds", controller: "Items", action: :bounds
  get "/status", controller: "Items", action: :status_probe
end
"##);
    write_file(&app, "config/application.rbst", r##"
application "cp6_ergo_oracle" do
  set :rust, :none
  database :sqlite, path: "ergo_oracle.sqlite3", env: "DATABASE_PATH", pool: 2
  migrations "db/migrate"

  params :GuardParams do
    field :missing, :i64, in: :query
    field :admin, :i64, in: :query
  end
  params :ListParams do
    field :min_id, :i64, in: :query
  end
  params :StatusParams do
    field :code, :i64, in: :query
  end

  law :concern_guards_and_expr_defs do
    miss = respond(:get, "/guard?missing=1&admin=0")
    assert_eq miss.status, 404
    adm = respond(:get, "/guard?missing=0&admin=1")
    assert_eq adm.status, 200
    assert adm.body.include?("admin-chrome")
    mem = respond(:get, "/guard?missing=0&admin=0")
    assert_eq mem.status, 200
    assert mem.body.include?("member-chrome")
  end

  law :multi_stmt_hygienic_defs do
    custom = respond(:get, "/custom")
    assert_eq custom.status, 201
    assert custom.body.include?("custom:ok")
    tag = respond(:get, "/tag")
    assert_eq tag.status, 200
    assert tag.body.include?("caller-safe")
    assert tag.body.include?("tag:left-right")
  end

  law :json_map_content_type_and_safe_nav_bounds do
    list = respond(:get, "/items?min_id=0")
    assert_eq list.status, 200
    assert_eq list.header("content-type"), "application/json; charset=utf-8"
    assert list.body.include?('"id":10')
    assert list.body.include?('"name":"alpha"')
    assert list.body.include?('"id":25')
    assert list.body.include?('"name":"beta"')

    b_nonempty = respond(:get, "/bounds?min_id=0")
    assert_eq b_nonempty.status, 200
    assert b_nonempty.body.include?('"first_id":10')
    assert b_nonempty.body.include?('"last_id":25')
    assert b_nonempty.body.include?('"first_note":"first-note"')
    assert b_nonempty.body.include?('"last_note":"none"')

    b_empty = respond(:get, "/bounds?min_id=999")
    assert_eq b_empty.status, 200
    assert b_empty.body.include?('"first_id":0')
    assert b_empty.body.include?('"last_id":0')
    assert b_empty.body.include?('"first_note":"none"')
  end

  law :dynamic_head_status do
    ok = respond(:get, "/status?code=204")
    assert_eq ok.status, 204
    bad = respond(:get, "/status?code=422")
    assert_eq bad.status, 422
  end
end
"##);

    let spec = app.join("config/application.rbst");
    let source = std::fs::read_to_string(&spec).unwrap();
    let ir = compile(&spec.to_string_lossy(), &source).expect("CP6 ergo oracle app must compile");
    let mut files = emit::files(&ir);
    let main_rs = files.get_mut("src/main.rs").unwrap();
    assert!(main_rs.contains("mod r2r_http_laws"));
    *main_rs = main_rs.replace(
        "let __db = std::sync::Arc::new(db::open_db().await.expect(\"law db\"));",
        "let mut __dbh = db::open_db().await.expect(\"law db\"); db::run_migrations(&mut __dbh).await.expect(\"law migrate\"); let __db = std::sync::Arc::new(__dbh);",
    );

    let out_dir = make_temp_dir("oracle_crate");
    for (rel, content) in &files { write_file(&out_dir, rel, content); }
    let _ = std::fs::remove_dir_all(&app);
    let target_dir = common::shared_emitted_target_dir();
    let out = common::run_cargo_offline_first(&["test", "--locked"], &out_dir.join("Cargo.toml"), Some(&target_dir), true);
    let stdout = String::from_utf8_lossy(&out.stdout).to_string();
    let stderr = String::from_utf8_lossy(&out.stderr).to_string();
    if out.status.success() { let _ = std::fs::remove_dir_all(&out_dir); }
    assert!(out.status.success(), "CP6 ergo emitted crate failed RUSTFLAGS=-Dwarnings cargo test --locked:\nSTDOUT:\n{stdout}\nSTDERR:\n{stderr}");
}

#[test]
fn cyclic_parameterized_def_rejected_with_e_axum_ctrl() {
    let src = r##"
application "cyclic_param_def" do
  controller :Loops do
    def index
      text ping("a")
    end
    def ping(x)
      pong(x)
    end
    def pong(y)
      ping(y)
    end
  end
  get "/loop", controller: "Loops", action: :index
end
"##;
    let err = compile("cyclic.rbst", src).expect_err("cyclic parameterized def must fail closed");
    assert_eq!(err.diagnostics.first().and_then(|d| d.code.as_deref()), Some("E-AXUM-CTRL"), "got: {err}");
}

#[test]
fn unsupported_def_params_rejected_and_nested_if_hygiene_and_single_eval_preserved() {
    for sig in ["def f(a = 1)", "def f(*rest)", "def f(k:)"] {
        let src = format!("application \"bad_p\" do\n  controller :C do\n    {sig}\n      text \"x\"\n    end\n  end\n  get \"/x\", controller: \"C\", action: :f\nend\n");
        let err = compile("bad_p.rbst", &src).expect_err(&format!("{sig} must fail closed"));
        assert_eq!(err.diagnostics.first().and_then(|d| d.code.as_deref()), Some("E-AXUM-CTRL"));
    }
    let web_src = r##"
application "web_ergo_oracle" do
  params :ModeParams do
    field :flag, :string, in: :query, optional: true
  end
  controller :Checks do
    def mark(cond)
      if cond
        tag = "inner"
      end
    end
    def dup_use(v)
      "#{v}-#{v}"
    end
    def show
      tag = "outer"
      val = params[:flag] || "z"
      mark(val == "1" || val == "2")
      label = (val == "1" || val == "2") ? "yes" : "no"
      doubled = dup_use(params[:flag] || "z")
      render json: { tag: tag, label: label, doubled: doubled }, content_type: "application/json; charset=utf-8"
    end
  end
  get "/check", controller: "Checks", action: :show, params: :ModeParams
  law :web_json_ct_if_and_hygiene do
    r1 = respond(:get, "/check?flag=1")
    assert_eq r1.status, 200
    assert_eq r1.header("content-type"), "application/json; charset=utf-8"
    assert r1.body.include?('"tag":"outer"')
    assert r1.body.include?('"label":"yes"')
    assert r1.body.include?('"doubled":"1-1"')
    r2 = respond(:get, "/check")
    assert_eq r2.status, 200
    assert r2.body.include?('"label":"no"')
    assert r2.body.include?('"doubled":"z-z"')
  end
end
"##;
    let ir = compile("web_ergo.rbst", web_src).expect("body_web oracle must compile");
    let route = ir.routes.iter().find(|r| r.path == "/check").unwrap();
    assert!(route.body_source.contains("__in_"), "nested-if local write and multi-use non-pure arg must use hygienic bindings: {}", route.body_source);
    let files = emit::files(&ir);
    let out_dir = make_temp_dir("web_ergo_crate");
    for (rel, content) in &files { write_file(&out_dir, rel, content); }
    let target_dir = common::shared_emitted_target_dir();
    let out = common::run_cargo_offline_first(&["test", "--locked"], &out_dir.join("Cargo.toml"), Some(&target_dir), true);
    let stdout = String::from_utf8_lossy(&out.stdout).to_string();
    let stderr = String::from_utf8_lossy(&out.stderr).to_string();
    if out.status.success() { let _ = std::fs::remove_dir_all(&out_dir); }
    assert!(out.status.success(), "body_web oracle failed RUSTFLAGS=-Dwarnings cargo test --locked:\nSTDOUT:\n{stdout}\nSTDERR:\n{stderr}");
}

#[test]
fn wave1_rails_idioms_and_param_cache_route_matching_oracle() {
    let root = make_temp_dir("wave1_rails_idioms");
    write_file(&root, "db/schema.rbst", r#"schema version: 1 do
  table :rooms do
    column :id, :i64, primary_key: true
    column :name, :string, null: false
  end
end
"#);
    write_file(&root, "config/locales/en.yml", "en:\n  greetings:\n    room: \"room:%{name}\"\n");
    write_file(&root, "app/decorators/room_decorator.rbst", "decorator :RoomDecorator do\n  def format_room_greeting(n)\n    t(\"greetings.room\", name: n)\n  end\nend\n");
    write_file(&root, "config/initializers/settings.rbst", r#"setting :response_cache_mb, env: "WAVE1_CACHE_MB", default: 16, type: :i64
"#);
    write_file(&root, "app/channels/heartbeat_channel.rbst", r#"channel "HeartbeatChannel"
"#);
    write_file(&root, "app/models/room/creatable.rbst", r#"concern :"Room::Creatable" do
  query :insert_room_row, args: { name: :string }, returns: :i64, sql: "INSERT INTO rooms (name) VALUES (:name) RETURNING id"
  query :find_room_name, args: { id: :i64 }, returns: :string?, sql: "SELECT name FROM rooms WHERE id = :id LIMIT 1"
  def create_named(name)
    transaction do
      id = insert_room_row(name: name)
      id
    end
  end
end
"#);
    write_file(&root, "app/models/room.rbst", r#"model :Room, table: :rooms do
  include :"Room::Creatable"
end
"#);
    write_file(&root, "app/controllers/rooms/opens_controller.rbst", r#"controller do
  decorate :RoomDecorator
  params :OpenRoomPath do
    field :room_id, :i64, in: :path
  end
  params :OpenRoomAtPath do
    field :room_id, :i64, in: :path
    field :msg_id, :i64, in: :path
  end
  params :CreateOpenRoom do
    field :name, :string, in: :query
  end
  rescue_from(:not_found) { render plain: "custom_nf", status: :not_found }
  def show
    raise :not_found if params[:room_id] == 998
    name = find_room_name!(id: params[:room_id])
    render plain: format_room_greeting(name)
  end
  def show_at
    render plain: "at:#{params[:room_id]}:#{params[:msg_id]}"
  end
  def create
    rid = create_named(params[:name])
    render plain: "created:#{rid}"
  end
end
"#);
    write_file(&root, "config/routes.rbst", r#"fragment dsl: :web do
  cable "/cable"
  resources :opens, module: :rooms, param: :room_id, only: %i[show create],
            params: { show: :OpenRoomPath, create: :CreateOpenRoom },
            cache: { show: :private } do
    get "@:msg_id", controller: "Opens", action: :show_at, params: :OpenRoomAtPath, cache: :private
  end
end
"#);
    let app_src = r#"application "wave1_idioms" do
  set :rust, :none
  database :sqlite, path: "wave1.sqlite3", env: "DATABASE_PATH"
  law :param_cache_hits_and_invalidation_work do
    c = respond(:post, "/opens?name=Lobby")
    assert_eq c.status, 200
    assert c.body.include?("created:1")
    r1 = respond(:get, "/opens/1")
    assert_eq r1.status, 200
    assert_eq r1.header("x-r2r-cache"), "miss"
    assert r1.body.include?("room:Lobby")
    r2 = respond(:get, "/opens/1")
    assert_eq r2.status, 200
    assert_eq r2.header("x-r2r-cache"), "hit"
    at1 = respond(:get, "/opens/1/@77")
    assert_eq at1.status, 200
    assert_eq at1.header("x-r2r-cache"), "miss"
    assert at1.body.include?("at:1:77")
    at2 = respond(:get, "/opens/1/@77")
    assert_eq at2.status, 200
    assert_eq at2.header("x-r2r-cache"), "hit"
    nf = respond(:get, "/opens/999")
    assert_eq nf.status, 404
    assert nf.body.include?("custom_nf")
    nf2 = respond(:get, "/opens/998")
    assert_eq nf2.status, 404
    assert nf2.body.include?("custom_nf")
  end
end
"#;
    let app_path = root.join("config/application.rbst");
    write_file(&root, "config/application.rbst", app_src);
    let ir = compile(app_path.to_str().unwrap(), app_src).expect("wave1 idioms app must compile");
    let files = emit::files(&ir);
    assert!(files["src/response_cache.rs"].contains("WAVE1_CACHE_MB"), "custom response_cache_mb env must propagate");
    assert!(files["src/cp5c_rt.rs"].contains("pub fn route_pattern_matches("), "must emit parameterized route matcher");
    let out_dir = make_temp_dir("wave1_idioms_crate");
    for (rel, content) in &files { write_file(&out_dir, rel, content); }
    let target_dir = common::shared_emitted_target_dir();
    let out = common::run_cargo_offline_first(&["test", "--locked"], &out_dir.join("Cargo.toml"), Some(&target_dir), true);
    let stdout = String::from_utf8_lossy(&out.stdout).to_string();
    let stderr = String::from_utf8_lossy(&out.stderr).to_string();
    let _ = std::fs::remove_dir_all(&root);
    if out.status.success() { let _ = std::fs::remove_dir_all(&out_dir); }
    assert!(out.status.success(), "wave1 idioms oracle failed:\nSTDOUT:\n{stdout}\nSTDERR:\n{stderr}");
}
