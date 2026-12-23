//! CP5c parity tests: convention auto-discovery, controller ergonomics, and a live --locked oracle.

use r2r_axum::{compile, emit};
use std::path::PathBuf;
use crate::common;
use std::sync::atomic::{AtomicUsize, Ordering};

static TMP_COUNTER: AtomicUsize = AtomicUsize::new(0);

fn make_temp_dir(prefix: &str) -> PathBuf {
    let id = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("r2r_axum_cp5c_{prefix}_{}_{}", std::process::id(), id));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn write(root: &PathBuf, rel: &str, body: &str) {
    let full = root.join(rel);
    if let Some(parent) = full.parent() {
        std::fs::create_dir_all(parent).unwrap();
    }
    std::fs::write(full, body).unwrap();
}

#[test]
fn autoloads_convention_tree_without_explicit_use_dsl() {
    let app = make_temp_dir("autoload");
    std::fs::create_dir_all(app.join("db/migrate")).unwrap();
    write(&app, "config/application.rbst", r##"
application "autoload_app" do
  set :views, "app/views"
  database :sqlite, path: "app.sqlite3", env: "DATABASE_PATH", pool: 2
  migrations "db/migrate"

  get "/ping" do
    text "pong"
  end
end
"##);
    write(&app, "db/schema.rbst", r##"
schema version: 1 do
  table :items do
    column :id, :i64, primary_key: true
    column :name, :string, limit: 120, null: false
  end
end
"##);
    write(&app, "app/models/item.rbst", r##"
fragment dsl: :web do
  record :ItemRow do
    field :id, :i64
    field :name, :string
  end
end
"##);
    write(&app, "app/controllers/application_controller.rbst", r##"
controller do
  layout_locals do
    site = "autoload"
  end
end
"##);
    write(&app, "app/controllers/concerns/auth.rbst", r##"
concern :Auth do
  def require_token
    head :not_found
  end
end
"##);
    write(&app, "app/controllers/items_controller.rbst", r##"
controller do
  include :Auth

  def index
    render json: { items: [] }
  end
end
"##);
    write(&app, "config/routes.rbst", r##"
fragment dsl: :web do
  resources :items, only: [:index]
end
"##);

    let spec = app.join("config/application.rbst");
    let source = std::fs::read_to_string(&spec).unwrap();
    let ir = compile(&spec.to_string_lossy(), &source).expect("auto-discovery app must compile");
    for rel in [
        "app/models/item.rbst",
        "app/controllers/application_controller.rbst",
        "app/controllers/items_controller.rbst",
        "config/routes.rbst",
    ] {
        assert!(ir.use_dsls.iter().any(|p| p == rel), "auto-discovery must queue {rel}: {:?}", ir.use_dsls);
    }
    assert!(!ir.use_dsls.iter().any(|p| p.contains("concerns/")), "concern files are parsed directly, not queued");
    assert_eq!(ir.sql.schema_path.as_deref(), Some("db/schema.rbst"));
    assert!(ir.cp5c.concerns.contains_key("auth"), "concern :Auth must be parsed from disk");
    assert!(ir.cp5c.controller_extras.get("items").is_some_and(|e| e.includes.iter().any(|i| i == "auth")));
    assert!(ir.routes.iter().any(|r| r.method == r2r_axum::HttpMethod::Get && r.path == "/items"));
    let files = emit::files(&ir);
    assert!(files.contains_key("src/db.rs"));
    assert!(files.contains_key("src/routes.rs"));
    let _ = std::fs::remove_dir_all(&app);
}

#[test]
fn unknown_flash_symbol_and_unknown_concern_fail_closed() {
    let bad_flash = r##"
application "bad_flash" do
  flash cookie: "_flash", notice: { saved: "Saved!" }
  post "/logout" do
    redirect_to "/", notice: :nope
  end
end
"##;
    let err = compile("bad_flash.rbst", bad_flash).expect_err("unknown flash symbol must fail");
    assert_eq!(err.diagnostics.first().and_then(|d| d.code.as_deref()), Some("E-CP5C-FLASH"));

    let bad_concern = r##"
application "bad_concern" do
  controller "Posts" do
    include :Missing
    def index
      render json: { ok: true }
    end
  end
  get "/posts", to: "posts#index"
end
"##;
    let err = compile("bad_concern.rbst", bad_concern).expect_err("unknown concern must fail");
    assert_eq!(err.diagnostics.first().and_then(|d| d.code.as_deref()), Some("E-CTRL-CONCERN"));

    let bad_law = r##"
application "bad_law" do
  law :broken do
    res = respond(:get, "/")
    assert_eq res.status, 999
  end
end
"##;
    let err = compile("bad_law.rbst", bad_law).expect_err("invalid law status must fail");
    assert_eq!(err.diagnostics.first().and_then(|d| d.code.as_deref()), Some("E-CP5C-LAW"));
}

#[test]
fn plain_app_emits_zero_cp5c_bloat() {
    let ir = compile("plain.rbst", "application \"plain\" do\n  get \"/\" do\n    text(\"ok\")\n  end\nend\n")
        .expect("plain app must compile");
    assert!(!ir.needs_cp5c_runtime());
    assert!(!ir.has_response_cache());
    let files = emit::files(&ir);
    for rel in ["src/cp5c_rt.rs", "src/response_cache.rs"] {
        assert!(!files.contains_key(rel), "plain app must not emit {rel}");
    }
    assert!(!files["src/main.rs"].contains("r2r_http_laws"));
    assert!(!files["src/main.rs"].contains("mod cp5c_rt;"));
    let toml = &files["Cargo.toml"];
    assert!(!toml.contains("reqwest"), "plain app must not add reqwest:\n{toml}");
    assert!(!toml.contains("tower ="), "plain app must not add tower:\n{toml}");
}

const CP5C_ORACLE_SOURCE: &str = r##"
application "cp5c_oracle_app" do
  setting :secret_key, env: "SECRET_KEY_BASE", default: "cp5c-test-secret-0123456789abcdef"
  set :trust_forwarded_for, true
  set :merge_query_params, true
  use_layer :front

  cookies secret: :secret_key
  flash cookie: "_app_session", notice: { saved: "Saved!" }, alert: { missing: "Missing!" }

  application_controller do
    layout_locals do
      site = "cp5c"
    end
    before_action :require_token

    def require_token
      head :not_found
    end
  end

  controller "Health" do
    concern :Auth do
      before_action :require_token

      def require_token
        head :not_found
      end
    end
    include :Auth
    rescue_from(ActiveRecord::RecordNotFound) { head :not_found }
    page_locals do
      page = "home"
    end
    view_local :greeting do
      "hi"
    end
    current :user, returns: :User?, required: :require_token, reader: :current_user do
      nil
    end

    def whoami
      render json: { user: current_user }
    end
  end

  get "/cached", cache: :private do
    text "cached-body"
  end

  post "/mutate" do
    text "mutated"
  end

  get "/etag-demo" do
    etag "\"v1\""
    text "hello"
  end

  post "/login" do
    if rate_limited?("login", to: 2, within: 60)
      render plain: "limited", status: 429
    else
      render plain: "ok"
    end
  end

  get "/flash-now" do
    render plain: flash_now(alert: "Rate limited")
  end

  post "/flash-demo" do
    redirect_to "/cached", notice: :saved
  end

  post "/expect" do
    user = params.expect(user: [:name])
    render json: { name: user["name"] }
  end

  get "/cookie-check" do
    render plain: cookie(:session_token, signed: false) || "missing"
  end

  post "/hook-demo" do
    out = webhook_post("http://127.0.0.1:9/hook", "{\"ok\":true}")
    render plain: out || "none"
  end

  get "/whoami", to: "health#whoami", skip: [:require_token]

  get "/client-ip" do
    text request_ip
  end

  get "/public-asset" do
    render plain: "public-body", headers: { "Cache-Control" => "public, max-age=60" }
  end

  not_found skip: [:require_token] do
    render plain: "custom 404", status: 404
  end

  law :health_and_etag do
    res = respond(:get, "/etag-demo")
    assert_eq res.status, 200
    assert_eq res.header("etag"), "\"v1\""
    assert res.body.include?("hello")
    res2 = respond(:get, "/etag-demo", headers: { "if-none-match" => "\"v1\"" })
    assert_eq res2.status, 304
  end

  law :private_cache_invalidation do
    first = respond(:get, "/cached")
    assert_eq first.status, 200
    assert_eq first.header("x-r2r-cache"), "miss"
    hit = respond(:get, "/cached")
    assert_eq hit.header("x-r2r-cache"), "hit"
    write = respond(:post, "/mutate")
    assert_eq write.status, 200
    again = respond(:get, "/cached")
    assert_eq again.header("x-r2r-cache"), "miss"
  end

  law :rate_limit_sliding_window do
    one = respond(:post, "/login")
    assert_eq one.status, 200
    two = respond(:post, "/login")
    assert_eq two.status, 200
    three = respond(:post, "/login")
    assert_eq three.status, 429
  end

  law :cookie_header_flash_and_expect do
    cookie = respond(:get, "/cookie-check", headers: { "cookie" => cookie_header(:session_token, "tok") })
    assert cookie.body.include?("tok")
    flash = respond(:get, "/flash-now")
    assert flash.body.include?("Rate limited")
    redirect = respond(:post, "/flash-demo")
    assert_eq redirect.status, 302
    assert redirect.header_present?("set-cookie")
    ok = respond(:post, "/expect", headers: { "content-type" => "application/x-www-form-urlencoded" }, body: "user%5Bname%5D=ada")
    assert_eq ok.status, 200
    assert ok.body.include?("ada")
    who = respond(:get, "/whoami")
    assert_eq who.status, 200
    ip = respond(:get, "/client-ip", headers: { "x-real-ip" => "10.0.0.9", "x-forwarded-for" => "198.51.100.42, 10.0.0.9" })
    assert_eq ip.status, 200
    assert_eq ip.body, "198.51.100.42"
    assert_eq ip.header("x-cache"), "bypass"
    pub1 = respond(:get, "/public-asset")
    assert_eq pub1.status, 200
    assert_eq pub1.header("x-cache"), "miss"
    pub2 = respond(:get, "/public-asset")
    assert_eq pub2.status, 200
    assert_eq pub2.header("x-cache"), "hit"
  end
end
"##;

#[test]
fn cp5c_live_dash_warnings_locked_offline_oracle() {
    let app_dir = make_temp_dir("oracle_src");
    let source = CP5C_ORACLE_SOURCE;
    let spec_path = app_dir.join("app.rbst");
    std::fs::write(&spec_path, source).unwrap();
    let ir = compile(&spec_path.to_string_lossy(), source).expect("CP5c oracle app must compile");
    assert!(ir.has_response_cache());
    assert_eq!(ir.cp5c.laws.len(), 4);
    let files = emit::files(&ir);
    assert!(files.contains_key("src/cp5c_rt.rs"));
    assert!(files.contains_key("src/response_cache.rs"));
    assert!(files["src/response_cache.rs"].contains("RESPONSE_CACHE_MB"), "response_cache.rs must be emitted via r2r_tower::emit_response_cache_rs");
    assert!(files["src/response_cache.rs"].contains("CACHE_TTL_SECS"), "response_cache.rs must include r2r-tower TTL support");
    assert_eq!(ir.not_found.as_ref().map(|nf| nf.skip_actions.clone()), Some(vec!["require_token".to_string()]));
    assert!(files["src/main.rs"].contains("mod r2r_http_laws"));
    assert!(files["src/routes.rs"].contains("etag_middleware"));
    assert!(files["src/main.rs"].contains("cache_middleware") || files["src/routes.rs"].contains("cache_middleware"));
    assert!(!files.contains_key("Cargo.lock") || files["Cargo.lock"].contains("reqwest"));

    let out_dir = make_temp_dir("emitted_crate");
    for (rel, content) in &files {
        let full = out_dir.join(rel);
        if let Some(parent) = full.parent() {
            std::fs::create_dir_all(parent).unwrap();
        }
        std::fs::write(full, content).unwrap();
    }
    let _ = std::fs::remove_dir_all(&app_dir);
    let target_dir = common::shared_emitted_target_dir();
    let test_out = common::run_cargo_offline_first(&["test", "--locked"], &out_dir.join("Cargo.toml"), Some(&target_dir), true);
    let stdout = String::from_utf8_lossy(&test_out.stdout).to_string();
    let stderr = String::from_utf8_lossy(&test_out.stderr).to_string();
    if test_out.status.success() { let _ = std::fs::remove_dir_all(&out_dir); }
    assert!(test_out.status.success(), "CP5c emitted crate failed RUSTFLAGS=-Dwarnings cargo test --locked:\nSTDOUT:\n{stdout}\nSTDERR:\n{stderr}");
}

#[test]
fn web_push_and_webhook_dsl_wire_runtime_deps() {
    let src = r##"
application "push_app" do
  web_push subject: "mailto:ops@example.test", public_key_env: "VAPID_PUBLIC_KEY", private_key_env: "VAPID_PRIVATE_KEY", allow_http_local: true
  post "/push" do
    code = web_push(params[:endpoint], params[:p256dh], params[:auth], "{\"title\":\"hi\"}", params[:pub], params[:priv], "mailto:ops@example.test")
    render plain: code.to_s
  end
end
"##;
    let ir = compile("push_app.rbst", src).expect("web_push app must compile");
    let files = emit::files(&ir);
    assert!(files.contains_key("src/web_push.rs"));
    assert!(files.contains_key("src/cp5c_rt.rs"));
    assert!(files["src/cp5c_rt.rs"].contains("web_push_send"));
    assert!(files["src/cp5c_rt.rs"].contains("fn rate_limited"));
    let bad = r##"
application "push_bad" do
  post "/push" do
    code = web_push("e", "p", "a", "{}", "pub", "priv", "mailto:ops@example.test")
    render plain: code.to_s
  end
end
"##;
    let err = compile("push_bad.rbst", bad).expect_err("undeclared web_push must fail closed");
    assert_eq!(err.diagnostics.first().and_then(|d| d.code.as_deref()), Some("E-CP5C-WEBPUSH"));
}

#[test]
fn static_and_not_found_accept_skip_and_request_ip_honors_trust_forwarded_for() {
    let src = r##"
application "edge_polish" do
  static "/assets", dir: "public", digest: true, max_age: 3600, skip: [:authenticate, :allow_browser]
  not_found skip: [:authenticate] do
    render plain: "missing", status: 404
  end
  get "/ip" do
    text request_ip
  end
end
"##;
    let ir = compile("edge_polish.rbst", src).expect("static & not_found skip must compile");
    assert_eq!(ir.statics[0].skip_actions, vec!["authenticate".to_string(), "allow_browser".to_string()]);
    assert_eq!(ir.not_found.as_ref().unwrap().skip_actions, vec!["authenticate".to_string()]);
    let files = emit::files(&ir);
    assert!(files["src/routes.rs"].contains("let __real = headers.get(\"x-real-ip\")"), "default request_ip must prefer x-real-ip");

    let bad_static = src.replace("skip: [:authenticate, :allow_browser]", "bogus: true");
    assert_eq!(
        compile("bad_static.rbst", &bad_static).unwrap_err().diagnostics[0].code.as_deref(),
        Some("E-AXUM-STATIC")
    );
    let bad_nf = src.replace("not_found skip: [:authenticate] do", "not_found bogus: true do");
    assert_eq!(
        compile("bad_nf.rbst", &bad_nf).unwrap_err().diagnostics[0].code.as_deref(),
        Some("E-AXUM-ROUTE")
    );
}

#[test]
fn application_controller_concerns_propagate_defs_and_before_actions_in_order() {
    let dir = make_temp_dir("app_ctrl_concerns");
    std::fs::create_dir_all(dir.join("app/controllers/concerns")).unwrap();
    std::fs::create_dir_all(dir.join("app/controllers/accounts/bots")).unwrap();
    std::fs::create_dir_all(dir.join("config")).unwrap();
    std::fs::write(
        dir.join("app/controllers/concerns/authentication.rbst"),
        "concern :Authentication do\n  before_action :authenticate\n  def authenticate\n    return head(401) if header(\"x-auth\").nil?\n  end\nend\n",
    ).unwrap();
    std::fs::write(
        dir.join("app/controllers/concerns/authorization.rbst"),
        "concern :Authorization do\n  def ensure_can_administer\n    return head(403) if header(\"x-admin\").nil?\n  end\nend\n",
    ).unwrap();
    std::fs::write(
        dir.join("app/controllers/application_controller.rbst"),
        "controller do\n  include :Authentication\n  include :Authorization\nend\n",
    ).unwrap();
    std::fs::write(
        dir.join("app/controllers/accounts/bots/keys_controller.rbst"),
        "controller do\n  include :Authentication\n  before_action :ensure_can_administer\n  def update\n    text \"rotated\"\n  end\nend\n",
    ).unwrap();
    std::fs::write(
        dir.join("config/routes.rbst"),
        "fragment dsl: :web do\n  put \"/account/bots/key\", controller: \"Accounts::Bots::Keys\", action: :update\nend\n",
    ).unwrap();
    let app_src = "application \"concern_inherit\" do\nend\n";
    let app_path = dir.join("config/application.rbst");
    std::fs::write(&app_path, app_src).unwrap();
    let ir = compile(&app_path.to_string_lossy(), app_src).expect("child controller must inherit defs and filters from application_controller concerns");
    let route = ir.routes.iter().find(|r| r.path == "/account/bots/key").expect("route lowered");
    assert_eq!(route.body_source.matches("x-auth").count(), 1, "re-including app concern must not emit duplicate before_action");
    let auth_pos = route.body_source.find("x-auth").expect("inherited authenticate filter must be emitted");
    let admin_pos = route.body_source.find("x-admin").expect("child ensure_can_administer filter must be emitted");
    assert!(auth_pos < admin_pos, "application_controller concern before_action must run before child before_action");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn singular_resource_resolves_plural_rails_controller_in_scope_module() {
    let dir = make_temp_dir("singular_res_plural_ctrl");
    std::fs::create_dir_all(dir.join("app/controllers/accounts")).unwrap();
    std::fs::create_dir_all(dir.join("config")).unwrap();
    std::fs::write(
        dir.join("app/controllers/accounts/join_codes_controller.rbst"),
        "controller do\n  def create\n    text \"rotated\"\n  end\nend\n",
    ).unwrap();
    std::fs::write(
        dir.join("config/routes.rbst"),
        "fragment dsl: :web do\n  scope path: \"account\", as: :account, module: \"accounts\" do\n    resource :join_code, only: [:create]\n  end\nend\n",
    ).unwrap();
    let app_src = "application \"singular_res\" do\nend\n";
    let app_path = dir.join("config/application.rbst");
    std::fs::write(&app_path, app_src).unwrap();
    let ir = compile(&app_path.to_string_lossy(), app_src).expect("singular resource must resolve plural controller accounts/join_codes");
    assert!(ir.routes.iter().any(|r| r.path == "/account/join_code" && r.body_source.contains("rotated")));
    let _ = std::fs::remove_dir_all(&dir);
}
