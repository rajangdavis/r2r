use r2r_axum::{build_reflection, compile, emit_files, AxumDomain, AxumServerDomain};
use r2r_core::domain::{Domain, DomainRegistry};
use r2r_core::effects::EffectPolicyPass;
use r2r_core::invariants::{CompilePolicy, InvariantPass, InvariantSuite};
use r2r_core::profile::Profiler;
use r2r_core::reflect::Effect;
use r2r_hyper::TlsProfile;
use r2r_sql::SqlAdapter;
use crate::common;

#[test]
fn starter_application_hello_web() {
    let src = r##"
application "hello_web", version: "0.1.0" do
  set :rust, :none
  set :port, 8080
  get "/", description: "Root greeting" do
    text("hello")
  end
end
"##;
    let mut profiler = Profiler::new("hello_web.rbst", src.len());
    let (table, files) = AxumDomain.compile_emit("hello_web.rbst", src, &mut profiler).unwrap();
    assert_eq!(table.compiler, "r2r-axum");
    assert_eq!(table.domain, "web");
    assert_eq!(table.root_keyword, "application");
    assert!(table.pure_dsl);
    assert_eq!(table.rust_items_count, 0);
    assert_eq!(table.entrypoints.len(), 1);
    assert_eq!(table.entrypoints[0].name, "GET /");
    assert!(files.contains_key("Cargo.toml"));
    assert!(files.contains_key("src/main.rs"));
    assert!(files.contains_key("src/routes.rs"));
    assert!(files.contains_key("src/listener.rs"));
    assert!(!files.contains_key("src/tls.rs"));
    assert!(!files.contains_key("src/db.rs"));
    let suite = InvariantSuite::default_universal();
    suite.run(&table, &files, &CompilePolicy::default()).unwrap();
}

#[test]
fn real_example_add_flat_server_form() {
    let src = r##"
# typed: true
server "calculator", version: "0.1.0"
set :port, 8080

params :CalcParams do
  field :a, :i32, in: :query
  field :b, :i32, in: :query
end

get "/add", params: :CalcParams, description: "Add two integers" do
  text((params[:a] + params[:b]).to_s)
end

params :UserId do
  field :id, :i64, in: :path
end

get "/users/:id", params: :UserId, description: "One user's id, as JSON" do
  json(params[:id])
end

cmd_fn :nap, program: "sleep", argv: ["2"], args: [], returns: :string

get "/slow", description: "Answers after about 2 seconds" do
  text("slept#{rust(:nap)}")
end
"##;
    let mut reg = DomainRegistry::new();
    reg.register(Box::new(AxumDomain)).unwrap();
    reg.register(Box::new(AxumServerDomain)).unwrap();
    let domain = reg.get_by_root("server").expect("server domain registered");
    let mut profiler = Profiler::new("add/config/application.rbst", src.len());
    let (table, files) = domain.compile_emit("add/config/application.rbst", src, &mut profiler).unwrap();
    assert_eq!(table.root_keyword, "server");
    assert_eq!(table.unit_name, "calculator");
    assert_eq!(table.types.len(), 2);
    assert_eq!(table.entrypoints.len(), 3);
    assert_eq!(table.externs.len(), 1);
    assert_eq!(table.externs[0].name, "nap");
    let slow = table.entrypoints.iter().find(|e| e.name == "GET /slow").unwrap();
    assert!(slow.effects.contains(&Effect::Io));
    assert!(slow.effects.contains(&Effect::Net));
    assert!(files["src/routes.rs"].contains("pub struct CalcParams"));
    assert!(files["src/routes.rs"].contains("pub struct UserId"));
}

#[test]
fn real_example_notes_sqlite_composed() {
    let src = r##"
server "notes", version: "0.1.0"
set :port, 8084
database :sqlite, path: "notes.sqlite3", env: "DATABASE_PATH"
migrations "db/migrate"

record :Note do
  field :id, :i64
  field :body, :string
  field :created_at, :string
  field :tag, :string, optional: true
end

query :recent_notes, args: { limit: :i64 }, returns: list(:Note), sql: <<~SQL
  SELECT id, body, created_at, tag FROM notes ORDER BY id DESC LIMIT :limit
SQL

query :find_note, args: { id: :i64 }, returns: :Note?, sql: "SELECT id, body, created_at, tag FROM notes WHERE id = :id"

query :add_note, args: { body: :string }, returns: :i64, sql: <<~SQL
  INSERT INTO notes (body, created_at) VALUES (:body, datetime('now')) RETURNING id
SQL

execute :delete_note, args: { id: :i64 }, sql: "DELETE FROM notes WHERE id = :id"

params :NewNote do
  field :body, :string, in: :form
end

params :NoteId do
  field :id, :i64, in: :path
end

post "/notes", params: :NewNote do
  add_note(body: params[:body]).to_s
end

get "/notes" do
  json(recent_notes(limit: 20))
end

get "/notes/:id", params: :NoteId do
  json(find_note(id: params[:id]))
end

delete "/notes/:id", params: :NoteId do
  delete_note(id: params[:id]).to_s
end
"##;
    let ir = compile("notes/config/application.rbst", src).unwrap();
    assert_eq!(ir.hyper.port, 8084);
    assert_eq!(ir.sql.database.as_ref().unwrap().adapter, SqlAdapter::Sqlite);
    assert_eq!(ir.sql.migrations.as_deref(), Some("db/migrate"));
    assert_eq!(ir.sql.records.len(), 1);
    assert_eq!(ir.sql.queries.len(), 3);
    assert_eq!(ir.sql.executes.len(), 1);
    let table = build_reflection(&ir);
    let post_notes = table.entrypoints.iter().find(|e| e.name == "POST /notes").unwrap();
    assert!(post_notes.effects.contains(&Effect::DbWrite));
    let get_notes = table.entrypoints.iter().find(|e| e.name == "GET /notes").unwrap();
    assert!(get_notes.effects.contains(&Effect::DbRead));
    let files = emit_files(&ir);
    assert!(files.contains_key("src/db.rs"));
    assert!(files["src/db.rs"].contains("pub struct Note"));
    assert!(files["src/main.rs"].contains("mod db;"));
}

#[test]
fn real_example_views_forms_and_settings() {
    let src = r##"
server "views", version: "0.1.0"
set :port, 8091
set :views, "app/views"
set :layout, :layout

params :SignupForm do
  field :name, :string, in: :form, min_length: 3, max_length: 8
  field :email, :string, in: :form, min_length: 3, max_length: 40
end

params :Greeting do
  field :show, :string, in: :query, optional: true
end

get "/signup", description: "The signup form" do
  render :signup, locals: { title: "Sign up", name: "", email: "", error: "" }
end

post "/signup", params: :SignupForm do
  render :thanks, locals: { title: "Thanks", name: params[:name] }
end

get "/greeting", params: :Greeting do
  render :greeting, layout: false, locals: { show: true }
end
"##;
    let ir = compile("views/config/application.rbst", src).unwrap();
    assert_eq!(ir.html.options.views_dir.as_deref(), Some("app/views"));
    assert_eq!(ir.html.options.default_layout.as_deref(), Some("layout"));
    let files = emit_files(&ir);
    assert!(files.contains_key("src/views.rs"));
    assert!(files["src/routes.rs"].contains("pub fn check(&self)"));
    assert!(files["src/routes.rs"].contains("at least 3 characters"));
}

#[test]
fn real_r2rkernel_org_application_block_pure() {
    let src = r##"
application "r2rkernel_org", version: "0.1.0" do
  set :rust, :none
  set :port, 8099
  set :layout, "layouts/application"

  use_layer :rack_defaults, security_headers: true
  use_layer :front, cache_mb: 0

  static "/assets", dir: "public", digest: true, max_age: 31536000
  serve_file "/source/application.rbst", from: "config/application.rbst"
  file "config/application.rbst", as: :app_source

  use_dsl "config/fragments/pages.rbst"
  use_dsl "config/fragments/domains.rbst"
  use_dsl "config/fragments/meta.rbst"
end
"##;
    let ir = compile("r2rkernel_org/config/application.rbst", src).unwrap();
    assert!(ir.pure_dsl);
    assert_eq!(ir.layers.len(), 2);
    assert_eq!(ir.statics.len(), 1);
    assert_eq!(ir.serve_files.len(), 1);
    assert_eq!(ir.embedded_files.len(), 1);
    assert_eq!(ir.use_dsls.len(), 3);
    let table = build_reflection(&ir);
    let files = emit_files(&ir);
    assert!(files.contains_key("src/layers.rs"));
    assert!(files["src/routes.rs"].contains("STATIC_MOUNTS"));
    assert!(files["src/routes.rs"].contains("SERVE_FILES"));
    let policy = CompilePolicy { forbid_rust_escape: true, ..CompilePolicy::default() };
    InvariantSuite::default_universal().run(&table, &files, &policy).unwrap();
}

#[test]
fn composed_full_stack_all_five_siblings_fips_pqc_pure() {
    let src = r##"
application "fortress_web", version: "1.0.0" do
  set :rust, :none
  set :fips, :strict
  set :pqc, :strict
  set :force_ssl, true
  set :port, 8443
  set :layout, :main
  set :jobs_backend, :sqlite

  tls :rustls_fips_pqc_hybrid, cert_env: "APP_CERT", key_env: "APP_KEY"
  use_layer :rack_defaults, security_headers: true
  use_layer :timeout, secs: 15

  database :sqlite, path: "fortress.db", env: "DATABASE_PATH"
  migrations "db/migrate"
  record :Item do
    field :id, :i64
    field :title, :string
  end
  query :list_items, args: { limit: :i64 }, returns: list(:Item), sql: "SELECT id, title FROM items LIMIT :limit"

  layout :main, template: "<html><title>{{ title }}</title><body>{{ yield }}</body></html>"
  view :index, locals: [:title, :heading], template: "<h1>{{ heading }}</h1>"

  job :NotifyWorker, queue: :critical, retries: 5 do
    arg :item_id, :i64
  end
  mailer :AlertMailer, from: "alerts@fortress.example" do
    mail :created, subject: "Item Created" do
      arg :email, :string
    end
  end

  get "/", effects: [:async, :net, :crypto, :db_read] do
    list_items(limit: 10)
  end
end
"##;
    let ir = compile("fortress.rbst", src).unwrap();
    assert_eq!(ir.hyper.tls_profile(), TlsProfile::RustlsFipsPqcHybrid);
    let table = build_reflection(&ir);
    let files = emit_files(&ir);
    for expected in [
        "Cargo.toml", "src/main.rs", "src/routes.rs", "src/listener.rs",
        "src/tls.rs", "src/layers.rs", "src/db.rs", "src/views.rs", "src/jobs.rs",
    ] {
        assert!(files.contains_key(expected), "missing emitted file {expected}");
    }
    assert!(files["Cargo.toml"].contains("aws-lc-rs"));
    assert!(files["Cargo.toml"].contains("fips"));
    assert!(files["src/tls.rs"].contains("MLKEM1024"));
    assert!(files["src/views.rs"].contains("escape_html"));
    assert!(files["src/jobs.rs"].contains("JobArgsNotifyWorker"));
    let policy = CompilePolicy {
        forbid_rust_escape: true,
        forbid_vacuous_laws: true,
        forbid_impure_laws: true,
        fips_strict: true,
        pqc_strict: true,
        release: false,
    };
    InvariantSuite::default_universal().run(&table, &files, &policy).unwrap();
    let lock = files.get("Cargo.lock").expect("fortress_web Cargo.lock must be emitted");
    assert!(lock.contains("name = \"aws-lc-rs\"\nversion = \"1.20.0\""));
    assert!(lock.contains("name = \"aws-lc-fips-sys\"\nversion = \"0.14.6\""));
    let fdir = make_temp_app_dir("fortress_web_oracle");
    for (rel, content) in &files {
        let full = fdir.join(rel);
        if let Some(p) = full.parent() { std::fs::create_dir_all(p).unwrap(); }
        std::fs::write(full, content).unwrap();
    }
    assert_cargo_locked_offline(&fdir, "fortress_web", lock);
    assert_cargo_check_deny_warnings(&fdir, "fortress_web");
    let _ = std::fs::remove_dir_all(&fdir);
}

#[test]
fn fips_pqc_aws_lc_rs_locked_offline_compile_oracle() {
    let src = r##"
application "fips_pqc_oracle", version: "1.0.0" do
  set :rust, :none
  set :fips, :strict
  set :pqc, :strict
  set :force_ssl, true
  set :port, 8443
  tls :rustls_fips_pqc_hybrid, cert_env: "APP_CERT", key_env: "APP_KEY"
  get "/" do
    render json: { status: "ok" }
  end
end
"##;
    let ir = compile("fips_pqc_oracle.rbst", src).unwrap();
    let table = build_reflection(&ir);
    let files = emit_files(&ir);
    let policy = CompilePolicy {
        forbid_rust_escape: true,
        forbid_vacuous_laws: true,
        forbid_impure_laws: true,
        fips_strict: true,
        pqc_strict: true,
        release: false,
    };
    InvariantSuite::default_universal().run(&table, &files, &policy).unwrap();
    let lock = files.get("Cargo.lock").expect("FIPS+PQC oracle Cargo.lock must be emitted");
    assert!(lock.contains("name = \"aws-lc-rs\"\nversion = \"1.20.0\""));
    assert!(lock.contains("name = \"aws-lc-fips-sys\"\nversion = \"0.14.6\""));
    let dir = make_temp_app_dir("fips_pqc_compile_oracle");
    for (rel, content) in &files {
        let full = dir.join(rel);
        if let Some(p) = full.parent() { std::fs::create_dir_all(p).unwrap(); }
        std::fs::write(full, content).unwrap();
    }
    assert_cargo_locked_offline(&dir, "FIPS+PQC oracle", lock);
    let tree = common::run_cargo_offline_first(
        &["tree", "--locked", "-e", "normal"],
        &dir.join("Cargo.toml"),
        None,
        false,
    );
    assert!(
        tree.status.success(),
        "FIPS+PQC oracle cargo tree --locked --offline -e normal failed:\n{}",
        String::from_utf8_lossy(&tree.stderr)
    );
    let tree_out = String::from_utf8_lossy(&tree.stdout);
    assert!(
        tree_out.contains("aws-lc-fips-sys v0.14.6"),
        "FIPS+PQC normal dep tree must include aws-lc-fips-sys v0.14.6:\n{tree_out}"
    );
    assert!(
        !tree_out.contains("ring v"),
        "FIPS+PQC normal dep tree must NOT include ring:\n{tree_out}"
    );
    assert_cargo_check_deny_warnings(&dir, "FIPS+PQC oracle");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn lang2_types_budget_and_effect_policy_enforcement() {
    let src = r##"
application "typed_api", version: "0.2.0" do
  set :rust, :none
  budget max_binary_kb: 4096, max_rss_mb: 32, max_p99_ms: 15

  enum :ApiStatus do
    variant :Ok
    variant :Failed, code: :i32, reason: :string
  end

  newtype :AccountId, :i64, min: 1

  database :sqlite, path: "api.db"
  execute :wipe_cache, args: { key: :string }, sql: "DELETE FROM cache WHERE k = :key"

  post "/cache/wipe", effects: [:async, :net] do
    wipe_cache(key: "all")
  end
end
"##;
    let ir = compile("typed_api.rbst", src).unwrap();
    assert_eq!(ir.tagged_enums.len(), 1);
    assert_eq!(ir.newtypes.len(), 1);
    assert_eq!(ir.resource_budget.as_ref().unwrap().max_p99_ms, Some(15));
    let table = build_reflection(&ir);
    let files = emit_files(&ir);
    assert!(files["src/routes.rs"].contains("pub enum ApiStatus"));
    assert!(files["src/routes.rs"].contains("pub struct AccountId"));
    // EffectPolicyPass must reject undeclared DbWrite on POST /cache/wipe!
    let err = EffectPolicyPass.check(&table, &files, &CompilePolicy::default()).unwrap_err();
    let msg = err.to_string();
    assert!(msg.contains("db_write") || msg.contains("E-EFFECT"), "unexpected error: {msg}");
}

#[test]
fn refusal_duplicate_route_and_unknown_params() {
    let dup_src = r##"
application "dup" do
  get "/ping" do text("a") end
  get "/ping" do text("b") end
end
"##;
    let err = compile("dup.rbst", dup_src).unwrap_err().to_string();
    assert!(err.contains("E-AXUM-DUP-ROUTE"), "got: {err}");

    let bad_params_src = r##"
application "bad_p" do
  get "/x", params: :MissingParams do text("x") end
end
"##;
    let err2 = compile("bad_p.rbst", bad_params_src).unwrap_err().to_string();
    assert!(err2.contains("E-AXUM-PARAMS"), "got: {err2}");

    let bad_path_src = r##"
application "bad_path" do
  params :WrongPath do
    field :other, :i64, in: :query
  end
  get "/users/:id", params: :WrongPath do text("x") end
end
"##;
    let err3 = compile("bad_path.rbst", bad_path_src).unwrap_err().to_string();
    assert!(err3.contains("E-AXUM-PATH-PARAM"), "got: {err3}");
}

#[test]
fn refusal_pure_mode_escape_sql_mismatch_and_bad_port() {
    let pure_escape = r##"
application "pure_fail" do
  set :rust, :none
  rust_crate "tokio-rustls", "0.26"
  get "/" do text("ok") end
end
"##;
    let err = compile("pure_fail.rbst", pure_escape).unwrap_err().to_string();
    assert!(err.contains("E-PURE"), "got: {err}");

    let sql_mismatch = r##"
application "sql_fail" do
  database :sqlite, path: "a.db"
  query :find_x, args: { id: :i64 }, returns: :i64, sql: "SELECT id FROM t WHERE id = :wrong"
end
"##;
    let err2 = compile("sql_fail.rbst", sql_mismatch).unwrap_err().to_string();
    assert!(err2.contains("E-SQL"), "got: {err2}");

    let bad_port = r##"
application "port_fail" do
  set :port, 70000
end
"##;
    let err3 = compile("port_fail.rbst", bad_port).unwrap_err().to_string();
    assert!(err3.contains("E-PORT"), "got: {err3}");
}

#[test]
fn refusal_inline_route_rust_escape_in_pure_mode_and_policy() {
    let in_file_pure = r##"
application "inline_pure_fail" do
  set :rust, :none
  get "/" do rust("1") end
end
"##;
    let err = compile("inline_pure_fail.rbst", in_file_pure).unwrap_err().to_string();
    assert!(err.contains("E-PURE"), "expected E-PURE, got: {err}");

    let policy_pure = r##"
application "inline_policy_fail" do
  get "/" do rust("1") end
end
"##;
    let ir = compile("inline_policy_fail.rbst", policy_pure).unwrap();
    let table = build_reflection(&ir);
    assert!(table.rust_items_count >= 1, "expected inline rust escape to increment rust_items_count");
    let files = emit_files(&ir);
    let policy = CompilePolicy { forbid_rust_escape: true, ..CompilePolicy::default() };
    let err2 = InvariantSuite::default_universal().run(&table, &files, &policy).unwrap_err().to_string();
    assert!(err2.contains("E-PURE") || err2.contains("rust"), "expected pure policy refusal, got: {err2}");
}

fn make_temp_app_dir(tag: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("r2r_axum_{tag}_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("config/fragments")).unwrap();
    dir
}

#[test]
fn use_dsl_fragments_merge_cycle_and_traversal_refusal() {
    let dir = make_temp_app_dir("frags");
    let app_path = dir.join("config/application.rbst");
    let app_src = r##"
application "frag_app", version: "0.1.0" do
  set :rust, :none
  file "config/application.rbst", as: :app_source
  use_dsl "config/fragments/a.rbst"
  use_dsl "config/fragments/b.rbst"
end
"##;
    std::fs::write(&app_path, app_src).unwrap();
    std::fs::write(
        dir.join("config/fragments/a.rbst"),
        r##"
fragment dsl: :web do
  params :ItemParams do
    field :id, :string, in: :path
  end
  get "/items/:id", params: :ItemParams do
    text(params[:id])
  end
end
"##,
    ).unwrap();
    std::fs::write(
        dir.join("config/fragments/b.rbst"),
        r##"
fragment do
  get "/up" do
    render plain: "ok", status: :ok
  end
  not_found do
    render plain: "missing", status: 404
  end
end
"##,
    ).unwrap();

    let ir = compile(app_path.to_str().unwrap(), app_src).unwrap();
    assert_eq!(ir.routes.len(), 2);
    assert!(ir.find_params("ItemParams").is_some());
    assert!(ir.not_found.is_some());
    assert!(ir.embedded_files[0].content.as_deref().unwrap_or("").contains("frag_app"));

    let cyc_app = dir.join("config/cyc.rbst");
    let cyc_src = "application \"cyc\" do\n  use_dsl \"config/fragments/c1.rbst\"\nend\n";
    std::fs::write(&cyc_app, cyc_src).unwrap();
    std::fs::write(dir.join("config/fragments/c1.rbst"), "fragment dsl: :web do\n  use_dsl \"config/fragments/c2.rbst\"\nend\n").unwrap();
    std::fs::write(dir.join("config/fragments/c2.rbst"), "fragment dsl: :web do\n  use_dsl \"config/fragments/c1.rbst\"\nend\n").unwrap();
    let cyc_err = compile(cyc_app.to_str().unwrap(), cyc_src).unwrap_err().to_string();
    assert!(cyc_err.contains("E-AXUM-DSL"), "expected E-AXUM-DSL cycle error, got: {cyc_err}");

    let trav_app = dir.join("config/trav.rbst");
    let trav_src = "application \"trav\" do\n  use_dsl \"../escape.rbst\"\nend\n";
    std::fs::write(&trav_app, trav_src).unwrap();
    let trav_err = compile(trav_app.to_str().unwrap(), trav_src).unwrap_err().to_string();
    assert!(trav_err.contains("E-AXUM-DSL"), "expected E-AXUM-DSL traversal error, got: {trav_err}");

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn not_found_refusals_and_fallback_emission() {
    let dup = r##"
application "dup_nf" do
  not_found do render plain: "a", status: 404 end
  not_found do render plain: "b", status: 404 end
end
"##;
    let err = compile("dup_nf.rbst", dup).unwrap_err().to_string();
    assert!(err.contains("E-AXUM-DUP-ROUTE"), "got: {err}");

    let pure_nf = r##"
application "pure_nf" do
  set :rust, :none
  not_found do rust("404") end
end
"##;
    let err2 = compile("pure_nf.rbst", pure_nf).unwrap_err().to_string();
    assert!(err2.contains("E-PURE"), "got: {err2}");

    let ok_nf = r##"
application "ok_nf" do
  set :rust, :none
  not_found do
    render plain: "not found", status: 404
  end
end
"##;
    let ir = compile("ok_nf.rbst", ok_nf).unwrap();
    let files = emit_files(&ir);
    let routes = &files["src/routes.rs"];
    assert!(routes.contains("pub async fn handle_not_found() -> axum::response::Response"));
    assert!(routes.contains(".fallback(handle_not_found)"));
}

#[test]
fn route_body_lowering_render_redirect_text_heredoc_and_case() {
    let src = r##"
application "lower_demo", version: "0.1.0" do
  set :rust, :none
  set :layout, "layouts/app"
  file "config/application.rbst", as: :app_source

  layout "layouts/app", template: "<html>{{ yield }}</html>"
  view "pages/home", locals: [:source_code], template: "<pre>{{ source_code }}</pre>"

  params :NameParams do
    field :name, :string, in: :path
  end

  get "/" do
    render "pages/home", locals: { source_code: file_text(:app_source) }
  end

  get "/up" do
    render plain: "ok", status: :ok
  end

  get "/old" do
    redirect_to("/start/", status: 301)
  end

  get "/sitemap.xml" do
    xml = <<~XML
      <?xml version="1.0"?>
      <urlset/>
    XML
    text(xml, content_type: "application/xml; charset=utf-8")
  end

  get "/d/:name", params: :NameParams do
    case params[:name]
    when "a"
      redirect_to("/d/a/", status: 301)
    else
      render plain: "nope", status: 404
    end
  end
end
"##;
    let ir = compile("lower_demo.rbst", src).unwrap();
    let files = emit_files(&ir);
    let routes = &files["src/routes.rs"];
    assert!(routes.contains("pub const EMBEDDED_FILE_APP_SOURCE: &str ="));
    assert!(routes.contains("crate::views::render_view_pages_home(None, &locals)"));
    assert!(routes.contains("EMBEDDED_FILE_APP_SOURCE.to_string()"));
    assert!(routes.contains("StatusCode::from_u16(200)"));
    assert!(routes.contains("StatusCode::from_u16(301)"));
    assert!(routes.contains("axum::http::header::LOCATION"));
    assert!(routes.contains("application/xml; charset=utf-8"));
    assert!(routes.contains("<urlset/>"));
    assert!(routes.contains("axum::extract::Path(path_name): axum::extract::Path<String>"));
    assert!(routes.contains("match path_name.as_str()"));
    assert!(!routes.contains("into_response(\"GET /"));
}

#[test]
fn real_r2rkernel_org_full_compile_and_emit() {
    let manifest = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let candidate = [
        manifest.join("../../r2rkernel_org/config/application.rbst"),
        manifest.join("../../../r2rkernel_org/config/application.rbst"),
    ]
    .into_iter()
    .find(|p| p.is_file());
    let Some(app_path) = candidate else {
        return;
    };
    let src = std::fs::read_to_string(&app_path).unwrap();
    let ir = compile(app_path.to_str().unwrap(), &src).unwrap();
    assert!(ir.routes.len() >= 15, "expected >=15 routes, got {}", ir.routes.len());
    for route_path in ["/", "/start/", "/kernel/", "/source/", "/apps/"] {
        assert!(
            ir.routes.iter().any(|r| r.path == route_path),
            "expected route `{route_path}` in r2rkernel_org"
        );
    }
    assert!(
        ir.routes.iter().any(|r| r.path == "/domains/" || r.path == "/dialects/"),
        "expected /domains/ or /dialects/ index route"
    );
    assert!(ir.not_found.is_some(), "expected not_found fallback");
    assert!(
        ir.find_params("DomainParams").is_some() || ir.find_params("DialectParams").is_some(),
        "expected DomainParams or DialectParams"
    );
    assert!(
        ir.embedded_files
            .iter()
            .any(|ef| ef.as_name == "app_source" && ef.content.as_deref().is_some_and(|c| !c.is_empty())),
        "expected hydrated app_source embedded file"
    );
    assert!(ir.html.layouts.len() >= 1, "expected >=1 layout, got {}", ir.html.layouts.len());
    assert!(ir.html.find_layout("layouts/application").is_some());
    assert!(ir.html.partials.len() >= 10, "expected >=10 partials, got {}", ir.html.partials.len());
    assert!(ir.html.views.len() >= 8, "expected >=8 views, got {}", ir.html.views.len());

    let files = emit_files(&ir);
    assert!(files.contains_key("src/views.rs"));
    assert!(files.contains_key("src/routes.rs"));
    let routes_rs = &files["src/routes.rs"];
    assert!(routes_rs.contains(".fallback(handle_not_found)"));
    assert!(routes_rs.contains("EMBEDDED_FILE_APP_SOURCE"));
    assert!(routes_rs.contains("render_view_pages_home"));
    assert!(routes_rs.contains("render_view_pages_start"));
    assert!(routes_rs.contains("render_view_pages_kernel"));
    assert!(routes_rs.contains("render_view_pages_source"));
    assert!(routes_rs.contains("render_view_pages_apps"));
    assert!(
        routes_rs.contains("render_view_pages_domain_show")
            || routes_rs.contains("render_view_pages_dialect_show"),
        "expected domain_show or dialect_show view call in routes.rs"
    );
    assert!(routes_rs.contains("application/xml; charset=utf-8"));
    assert!(routes_rs.contains("axum::extract::Path(path_name)"));
    assert!(!routes_rs.contains("into_response(\"GET /"), "unexpected GET stub fallback in routes.rs");
}

#[test]
fn route_has_rust_escape_fails_closed_and_ignores_strings() {
    assert!(!r2r_axum::reader::route_has_rust_escape(
        r#"do text("rust(\"ok\")") end"#
    ));
    assert!(r2r_axum::reader::route_has_rust_escape(
        r#"do rust("1 + 1") end"#
    ));
    assert!(r2r_axum::reader::route_has_rust_escape(
        r#"do rust("unclosed" end"#
    ));
}

#[test]
fn path_param_response_body_emits_owned_clone() {
    let src = r#"
application "echo_api", version: "0.1.0" do
  params :IdParams do
    field :id, :string, in: :path
  end

  get "/echo/:id", params: :IdParams do
    text(params[:id])
  end

  get "/plain/:id", params: :IdParams do
    render plain: params[:id], status: :ok
  end
end
"#;
    let ir = compile("echo_api.rbst", src).unwrap();
    let files = emit_files(&ir);
    let routes_rs = &files["src/routes.rs"];
    assert!(
        routes_rs.contains("path_id.clone()"),
        "expected owned String `path_id.clone()` for response body:\n{routes_rs}"
    );
    assert!(
        !routes_rs.contains("path_id.as_str()"),
        "non-'static `&str` must not be emitted as response body:\n{routes_rs}"
    );
}

#[cfg(unix)]
#[test]
fn symlink_escaping_app_root_is_rejected() {
    use std::os::unix::fs::symlink;
    let base = std::env::temp_dir().join(format!("r2r_axum_symlink_test_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    let outside = base.join("outside");
    let app = base.join("app");
    std::fs::create_dir_all(&outside).unwrap();
    std::fs::create_dir_all(app.join("config/fragments")).unwrap();
    let secret = outside.join("secret.rbst");
    std::fs::write(&secret, "fragment dsl: :web do\n  get \"/leak\" do\n    render plain: \"no\"\n  end\nend\n").unwrap();
    symlink(&secret, app.join("config/fragments/link.rbst")).unwrap();
    let app_file = app.join("config/application.rbst");
    let app_src = "application \"sym_app\", version: \"0.1.0\" do\n  use_dsl \"config/fragments/link.rbst\"\nend\n";
    std::fs::write(&app_file, app_src).unwrap();

    let err = compile(app_file.to_str().unwrap(), app_src).unwrap_err();
    let rendered = err.render(Some(app_src));
    assert!(
        rendered.contains("E-AXUM-DSL") && rendered.contains("symlink"),
        "expected symlink escape error, got:\n{rendered}"
    );
    let _ = std::fs::remove_dir_all(&base);
}
#[test]
fn propshaft_sha1_vectors_and_css_url_rewriting() {
    use r2r_axum::propshaft::{compile_asset, digest_asset, fingerprint_rel, sha1_hex};
    use std::collections::BTreeMap;

    assert_eq!(sha1_hex(b""), "da39a3ee5e6b4b0d3255bfef95601890afd80709");
    assert_eq!(sha1_hex(b"abc"), "a9993e364706816aba3e25717850c26c9cd0d89d");
    assert_eq!(sha1_hex(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"), "84983e441c3bd26ebaae4aa1f95129e5e54670f1");

    let mut texts: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    texts.insert("fonts/mono.woff2".to_string(), b"WOFF2DATA".to_vec());
    texts.insert(
        "site.css".to_string(),
        b"@font-face{src:url(\"fonts/mono.woff2?v=1\");} .a{background:url(\"data:image/svg+xml,foo\");filter:url(#melt);background-image:url(https://example.com/a.png);}".to_vec(),
    );

    let font_digest = digest_asset("fonts/mono.woff2", &texts);
    assert_eq!(font_digest.len(), 8);
    let font_finger = fingerprint_rel("fonts/mono.woff2", &font_digest);
    assert_eq!(font_finger, format!("fonts/mono-{font_digest}.woff2"));

    let css_digest = digest_asset("site.css", &texts);
    let mut expected_payload = texts["site.css"].clone();
    expected_payload.extend_from_slice(&texts["fonts/mono.woff2"]);
    expected_payload.extend_from_slice(b"1.0");
    assert_eq!(css_digest, &sha1_hex(&expected_payload)[..8]);

    let mut fingers = BTreeMap::new();
    fingers.insert("fonts/mono.woff2".to_string(), font_finger.clone());
    fingers.insert("site.css".to_string(), fingerprint_rel("site.css", &css_digest));

    let compiled = String::from_utf8(compile_asset("site.css", &texts["site.css"], &fingers, "/assets")).unwrap();
    assert!(compiled.contains(&format!("url(\"/assets/{font_finger}?v=1\")")), "rewritten css:\n{compiled}");
    assert!(compiled.contains("url(\"data:image/svg+xml,foo\")"));
    assert!(compiled.contains("url(#melt)"));
    assert!(compiled.contains("url(https://example.com/a.png)"));
    let padded = String::from_utf8(compile_asset("site.css", b"body{src:url( \"fonts/mono.woff2\" );}", &fingers, "/assets")).unwrap();
    assert!(padded.contains(&format!("url(\"/assets/{font_finger}\")")), "padded url css:\n{padded}");
}

#[test]
fn custom_rust_crate_override_omits_default_cargo_lock() {
    let src = r#"application "custom_dep", version: "0.1.0" do
  rust_crate "tokio", "1", features: ["full"]
  get "/up" do
    render plain: "ok"
  end
end
"#;
    let ir = r2r_axum::compile("app.rbst", src).unwrap();
    let files = r2r_axum::emit_files(&ir);
    assert!(!files.contains_key("Cargo.lock"), "custom rust_crate override must not emit default Cargo.lock");
}

#[test]
fn lockfile_pin_covers_default_and_gzip_and_rejects_unvetted() {
    let pinned = r2r_axum::lockfile::pin("demo_site", "0.1.0", &["axum", "flate2", "serde", "serde_json", "tokio"]);
    let lock = pinned.expect("default + gzip deps must be vetted");
    assert!(lock.starts_with("# This file is automatically @generated by Cargo.\n# It is not intended for manual editing.\nversion = 4\n"));
    assert!(lock.contains("name = \"demo_site\""));
    assert!(lock.contains("name = \"axum\"\nversion = \"0.8.9\""));
    assert!(lock.contains("name = \"flate2\"\nversion = \"1.1.11\""));
    assert!(lock.contains("name = \"zlib-rs\""));

    assert!(r2r_axum::lockfile::pin("demo_site", "0.1.0", &["axum", "nonexistent_unvetted_crate"]).is_none());
}

#[test]
fn axum_08_routes_static_assets_and_binaries_emission() {
    use r2r_core::{Domain, Profiler};

    let base = std::env::temp_dir().join(format!("r2r_axum_propshaft_emit_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    std::fs::create_dir_all(base.join("config")).unwrap();
    std::fs::create_dir_all(base.join("public/fonts")).unwrap();
    std::fs::create_dir_all(base.join("app/views/pages")).unwrap();
    std::fs::write(base.join("public/fonts/osamu.woff2"), b"FONTBYTES").unwrap();
    std::fs::write(base.join("public/site.css"), b"body{src:url(\"fonts/osamu.woff2\");}").unwrap();
    std::fs::write(base.join("app/views/pages/home.html"), "<link href=\"{{ asset_path \"site.css\" }}\">").unwrap();
    let app_src = [
        "application \"site_smoke\", version: \"0.1.0\" do",
        "  set :rust, :none",
        "  use_layer :rack_defaults, security_headers: true",
        "  use_layer :front, cache_mb: 0",
        "  static \"/assets\", dir: \"public\", digest: true, max_age: 31536000",
        "  serve_file \"/source/application.rbst\", from: \"config/application.rbst\"",
        "  params :Slug do",
        "    field :name, :string, in: :path",
        "  end",
        "  get \"/domains/:name/\", params: :Slug do",
        "    render \"pages/home\"",
        "  end",
        "end",
    ].join("\n") + "\n";
    let app_file = base.join("config/application.rbst");
    std::fs::write(&app_file, &app_src).unwrap();

    let mut prof = Profiler::new(app_file.to_str().unwrap(), app_src.len());
    let (_table, files, binaries) = AxumDomain
        .compile_emit_with_binaries(app_file.to_str().unwrap(), &app_src, &mut prof)
        .expect("compile_emit_with_binaries should succeed");

    assert!(files["Cargo.toml"].contains("axum = { version = \"0.8\""));
    assert!(files["Cargo.toml"].contains("flate2 ="));
    assert!(files["Cargo.toml"].contains("[workspace]"));
    assert!(files.contains_key("Cargo.lock"));
    assert!(files["src/layers.rs"].contains("apply_security_headers"));
    assert!(files["src/layers.rs"].contains("apply_gzip_front"));
    let routes_rs = &files["src/routes.rs"];
    assert!(routes_rs.contains(".route(\"/domains/{name}/\""), "axum 0.8 path syntax:\n{routes_rs}");
    assert!(routes_rs.contains(".route(\"/assets/{*path}\", routing::get(serve_static_0))"));
    assert!(routes_rs.contains("STATIC_ASSETS_0"));
    assert!(routes_rs.contains("public, max-age=31536000, immutable"));
    assert!(binaries.contains_key("config/application.rbst"));
    assert_eq!(binaries["config/application.rbst"], app_src.as_bytes());
    assert!(binaries.keys().any(|k| k.starts_with("public/site-") && k.ends_with(".css")));
    assert!(binaries.keys().any(|k| k.starts_with("public/fonts/osamu-") && k.ends_with(".woff2")));
    assert!(files["src/views.rs"].contains("\"site.css\", \"/assets/site-"));

    let _ = std::fs::remove_dir_all(&base);
}

#[cfg(unix)]
#[test]
fn propshaft_rejects_static_symlink_escape() {
    use std::os::unix::fs::symlink;
    let base = std::env::temp_dir().join(format!("r2r_axum_static_sym_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    let outside = base.join("outside");
    let app = base.join("app");
    std::fs::create_dir_all(&outside).unwrap();
    std::fs::create_dir_all(app.join("config")).unwrap();
    std::fs::create_dir_all(app.join("public")).unwrap();
    let secret = outside.join("secret.css");
    std::fs::write(&secret, "body{}").unwrap();
    symlink(&secret, app.join("public/escape.css")).unwrap();
    let app_src = "application \"sym_static\", version: \"0.1.0\" do\n  static \"/assets\", dir: \"public\", digest: true\nend\n";
    let app_file = app.join("config/application.rbst");
    std::fs::write(&app_file, app_src).unwrap();

    let err = compile(app_file.to_str().unwrap(), app_src).unwrap_err();
    let rendered = err.render(Some(app_src));
    assert!(rendered.contains("E-AXUM-STATIC") && rendered.contains("symlink"), "got:\n{rendered}");
    let _ = std::fs::remove_dir_all(&base);
}
#[test]
fn lockfile_pin_matches_cargo_locked_offline() {
    let base = std::env::temp_dir().join(format!("r2r_axum_lock_verify_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    std::fs::create_dir_all(base.join("src")).unwrap();
    let src = [
        "application \"lock_smoke\", version: \"0.1.0\" do",
        "  use_layer :rack_defaults, security_headers: true",
        "  use_layer :front, cache_mb: 0",
        "  get \"/up\" do",
        "    render plain: \"ok\", status: :ok",
        "  end",
        "end",
    ].join("\n") + "\n";
    let ir = compile("lock_smoke.rbst", &src).unwrap();
    let files = emit_files(&ir);
    let pinned_lock = files.get("Cargo.lock").expect("Cargo.lock must be emitted").clone();
    for (rel, content) in &files {
        let full = base.join(rel);
        if let Some(p) = full.parent() { std::fs::create_dir_all(p).unwrap(); }
        std::fs::write(full, content).unwrap();
    }
    let out = common::run_cargo_offline_first(
        &["metadata", "--format-version", "1", "--locked"],
        &base.join("Cargo.toml"),
        None,
        false,
    );
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr).into_owned();
        let _ = common::run_cargo_offline_first(
            &["metadata", "--format-version", "1"],
            &base.join("Cargo.toml"),
            None,
            false,
        );
        let actual = std::fs::read_to_string(base.join("Cargo.lock")).unwrap_or_default();
        let mut diffs = Vec::new();
        let a_lines: Vec<&str> = pinned_lock.lines().collect();
        let b_lines: Vec<&str> = actual.lines().collect();
        let a_pkgs: std::collections::BTreeMap<&str, &str> = pinned_lock.split("[[package]]\n").skip(1).filter_map(|b| Some((b.lines().next()?, b))).collect();
        let b_pkgs: std::collections::BTreeMap<&str, &str> = actual.split("[[package]]\n").skip(1).filter_map(|b| Some((b.lines().next()?, b))).collect();
        for (k, v) in &b_pkgs {
            if a_pkgs.get(k) != Some(v) {
                diffs.push(format!("=== DIFF {k} ===\n--- pinned ---\n{}\n+++ cargo +++\n{v}", a_pkgs.get(k).copied().unwrap_or("<missing>")));
            }
        }
        for k in a_pkgs.keys() {
            if !b_pkgs.contains_key(k) {
                diffs.push(format!("=== EXTRA IN PINNED {k} ==="));
            }
        }
        let _ = std::fs::remove_dir_all(&base);
        panic!("cargo metadata --locked failed ({} vs {} lines):\n{err}\n{}", a_lines.len(), b_lines.len(), diffs.join("\n"));
    }
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn axum_use_layer_canonical_host_emits_outermost_middleware_and_validates() {
    let src_default = r##"
application "canon_site", version: "0.1.0" do
  use_layer :rack_defaults, security_headers: true
  use_layer :front, cache_mb: 0
  use_layer :canonical_host, host: "r2rkernel.org"
  get "/up" do
    render plain: "ok", status: :ok
  end
end
"##;
    let ir = compile("canon_site.rbst", src_default).unwrap();
    let files = emit_files(&ir);
    let layers = &files["src/layers.rs"];
    assert!(layers.contains(r#"pub const CANONICAL_HOST: &str = "r2rkernel.org";"#));
    assert!(layers.contains("pub const CANONICAL_HOST_STATUS: u16 = 301;"));
    assert!(layers.contains(r#"pub const CANONICAL_HOST_SKIP_PATHS: &[&str] = &["/up"];"#));
    assert!(layers.contains("async fn apply_canonical_host"));
    assert!(layers.contains("CANONICAL_HOST_SKIP_PATHS.iter().any"));
    assert!(layers.contains(r#"host.eq_ignore_ascii_case("localhost")"#));
    let sec_pos = layers.find(".layer(axum::middleware::from_fn(apply_security_headers))").unwrap();
    let gz_pos = layers.find(".layer(axum::middleware::from_fn(apply_gzip_front))").unwrap();
    let ch_pos = layers.find(".layer(axum::middleware::from_fn(apply_canonical_host))").unwrap();
    assert!(sec_pos < gz_pos && gz_pos < ch_pos, "canonical_host must be outermost layer");

    let src_custom = r##"
application "canon_www", version: "0.1.0" do
  use_layer :canonical_host, host: "www.r2rkernel.org", status: 308, skip_paths: "/up,/healthz"
  get "/up" do
    render plain: "ok", status: :ok
  end
end
"##;
    let ir_www = compile("canon_www.rbst", src_custom).unwrap();
    let files_www = emit_files(&ir_www);
    let layers_www = &files_www["src/layers.rs"];
    assert!(layers_www.contains(r#"pub const CANONICAL_HOST: &str = "www.r2rkernel.org";"#));
    assert!(layers_www.contains("pub const CANONICAL_HOST_STATUS: u16 = 308;"));
    assert!(layers_www.contains(r#"pub const CANONICAL_HOST_SKIP_PATHS: &[&str] = &["/up", "/healthz"];"#));
    assert!(layers_www.contains(".layer(axum::middleware::from_fn(apply_canonical_host))"));

    let bad_src = r##"
application "canon_bad", version: "0.1.0" do
  use_layer :canonical_host, host: "https://r2rkernel.org"
  get "/up" do
    render plain: "ok", status: :ok
  end
end
"##;
    let err = compile("canon_bad.rbst", bad_src).unwrap_err();
    assert_eq!(err.diagnostics[0].code.as_deref(), Some("E-TOWER-CANONICAL-HOST"));
}

fn assert_cargo_locked_offline(dir: &std::path::Path, label: &str, pinned_lock: &str) {
    let meta = common::run_cargo_offline_first(
        &["metadata", "--format-version", "1", "--locked"],
        &dir.join("Cargo.toml"),
        None,
        false,
    );
    if meta.status.success() {
        return;
    }
    let err = String::from_utf8_lossy(&meta.stderr).into_owned();
    let _ = common::run_cargo_offline_first(
        &["metadata", "--format-version", "1"],
        &dir.join("Cargo.toml"),
        None,
        false,
    );
    let actual = std::fs::read_to_string(dir.join("Cargo.lock")).unwrap_or_default();
    let a_pkgs: std::collections::BTreeMap<String, &str> = pinned_lock
        .split("[[package]]\n")
        .skip(1)
        .filter_map(|b| {
            let mut lines = b.lines();
            let n = lines.next()?;
            let v = lines.next()?;
            Some((format!("{n} {v}"), b))
        })
        .collect();
    let b_pkgs: std::collections::BTreeMap<String, &str> = actual
        .split("[[package]]\n")
        .skip(1)
        .filter_map(|b| {
            let mut lines = b.lines();
            let n = lines.next()?;
            let v = lines.next()?;
            Some((format!("{n} {v}"), b))
        })
        .collect();
    let mut diffs = Vec::new();
    for (k, v) in &b_pkgs {
        if a_pkgs.get(k) != Some(v) {
            diffs.push(format!("=== DIFF {k} ===\n--- pinned ---\n{}\n+++ cargo +++\n{v}", a_pkgs.get(k).copied().unwrap_or("<missing>")));
        }
    }
    for k in a_pkgs.keys() {
        if !b_pkgs.contains_key(k) {
            diffs.push(format!("=== EXTRA IN PINNED {k} ==="));
        }
    }
    panic!("{label} Cargo.lock failed cargo metadata --locked:\n{err}\n{}", diffs.join("\n"));
}

fn assert_cargo_check_deny_warnings(dir: &std::path::Path, label: &str) {
    let target_dir = common::shared_emitted_target_dir();
    let out = common::run_cargo_offline_first(
        &["check", "--locked"],
        &dir.join("Cargo.toml"),
        Some(&target_dir),
        true,
    );
    assert!(
        out.status.success(),
        "{label} emitted binary crate failed RUSTFLAGS=-Dwarnings cargo check --locked:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn chirps_sqlite_app_emits_real_db_state_json_routes_and_locked_lockfile() {
    let app_dir = make_temp_app_dir("chirps_sqlite");
    std::fs::create_dir_all(app_dir.join("config")).unwrap();
    std::fs::create_dir_all(app_dir.join("db/migrate")).unwrap();
    let schema_src = r##"
schema version: 20260401 do
  table :chirps do
    column :id, :i64, primary_key: true
    column :author_username, :string, null: false
    column :text, :text, null: false
    column :created_at, :timestamp, null: false
    index [:created_at]
  end
end
"##;
    std::fs::write(app_dir.join("db/schema.rbst"), schema_src).unwrap();
    std::fs::write(
        app_dir.join("db/migrate/001_seed.sql"),
        "INSERT OR IGNORE INTO chirps (id, author_username, text, created_at) VALUES (1, 'alice', 'hello', '2026-01-01 00:00:00');\n",
    )
    .unwrap();

    let app_src = r##"
application "chirps_sqlite", version: "0.1.0" do
  set :rust, :none
  set :port, 8080
  use_layer :rack_defaults, security_headers: true
  use_layer :front, cache_mb: 0

  database :sqlite, path: "chirps.sqlite3", env: "DATABASE_PATH", pool: 4
  schema "db/schema.rbst"
  migrations "db/migrate"

  record :Chirp do
    field :id, :i64
    field :author_username, :string
    field :text, :string
    field :created_at, :string
  end

  query :count_chirps, args: {}, returns: :i64, sql: "SELECT COUNT(*) FROM chirps"
  query :list_chirps, args: { limit: :i64, offset: :i64 }, returns: list(:Chirp), sql: <<~SQL
    SELECT id, author_username, text, created_at FROM chirps ORDER BY id DESC LIMIT :limit OFFSET :offset
  SQL
  query :find_chirp, args: { id: :i64 }, returns: :Chirp?, sql: <<~SQL
    SELECT id, author_username, text, created_at FROM chirps WHERE id = :id
  SQL

  params :ListChirps do
    field :page, :i64, in: :query, optional: true
  end

  params :ChirpId do
    field :id, :i64, in: :path
  end

  get "/up" do
    render plain: "ok", status: :ok
  end

  get "/api/v1/chirps", params: :ListChirps do
    page = params[:page] || 1
    page = 1 if page < 1
    per_page = 20
    offset = (page - 1) * per_page
    total = db.count_chirps
    total_pages = (total + per_page - 1) / per_page
    total_pages = 1 if total_pages < 1
    rows = db.list_chirps(limit: per_page, offset: offset)
    render json: {
      page: page,
      per_page: per_page,
      total: total,
      total_pages: total_pages,
      prev_page_url: (page > 1 ? "/api/v1/chirps?page=#{page - 1}" : nil),
      next_page_url: (page < total_pages ? "/api/v1/chirps?page=#{page + 1}" : nil),
      chirps: rows.map { |c| {
        id: c.id,
        author_username: c.author_username,
        text: c.text,
        created_at: c.created_at,
      } },
    }
  end

  get "/api/v1/chirps/:id", params: :ChirpId do
    c = db.find_chirp(id: params[:id])
    if c.nil?
      render json: { error: "not found" }, status: :not_found
    else
      render json: {
        id: c.id,
        author_username: c.author_username,
        text: c.text,
        created_at: c.created_at,
      }
    end
  end
end
"##;
    let app_path = app_dir.join("config/application.rbst");
    std::fs::write(&app_path, app_src).unwrap();

    let ir = compile(app_path.to_str().unwrap(), app_src).unwrap();
    assert!(ir.has_sql());
    assert_eq!(ir.sql.schema.as_ref().unwrap().tables.len(), 1);
    assert_eq!(ir.sql.migration_files.len(), 1);

    let files = emit_files(&ir);
    let cargo_toml = &files["Cargo.toml"];
    assert!(cargo_toml.contains("rusqlite = { version = \"0.42\", features = [\"bundled\", \"hooks\"] }"));
    assert!(!cargo_toml.contains("sqlx"));

    let main_rs = &files["src/main.rs"];
    assert!(main_rs.contains("--schema-check"));
    assert!(main_rs.contains("db::schema_check().await"));
    assert!(main_rs.contains("db::open_db().await"));
    assert!(main_rs.contains("db::run_migrations(&mut db_handle).await"));
    assert!(main_rs.contains("db::prepare_all_queries(&mut db_handle).await"));
    assert!(main_rs.contains("routes::router(db)"));

    let routes_rs = &files["src/routes.rs"];
    assert!(routes_rs.contains("#[serde(default)]\n    pub page: Option<i64>,"));
    assert!(routes_rs.contains("pub fn router(db: std::sync::Arc<crate::db::DbHandle>) -> Router"));
    assert!(routes_rs.contains(".with_state(db);"));
    assert!(routes_rs.contains("axum::extract::State(db): axum::extract::State<std::sync::Arc<crate::db::DbHandle>>"));
    assert!(routes_rs.contains("axum::extract::Query(query_params): axum::extract::Query<ListChirps>"));
    assert!(routes_rs.contains("axum::extract::Path(path_id): axum::extract::Path<i64>"));
    assert!(routes_rs.contains("crate::db::count_chirps(&db).await"));
    assert!(routes_rs.contains("crate::db::list_chirps(&db, &crate::db::ListChirpsParams { limit: per_page, offset: offset }).await"));
    assert!(routes_rs.contains("rows.iter().map(|c|"));
    assert!(routes_rs.contains("if page < 1_i64 {"));
    assert!(routes_rs.contains("let offset = (page - 1_i64) * per_page;"));
    assert!(routes_rs.contains("match c {"));
    assert!(routes_rs.contains("serde_json::Value::Null"));

    let lock = files.get("Cargo.lock").expect("SQLite Cargo.lock must be emitted");
    assert!(lock.contains("name = \"rusqlite\"\nversion = \"0.42.0\""));
    assert!(!lock.contains("name = \"sqlx\""));

    let out_dir = app_dir.join("out");
    for (rel, content) in &files {
        let full = out_dir.join(rel);
        if let Some(p) = full.parent() { std::fs::create_dir_all(p).unwrap(); }
        std::fs::write(full, content).unwrap();
    }
    assert_cargo_locked_offline(&out_dir, "SQLite", lock);
    assert_cargo_check_deny_warnings(&out_dir, "SQLite");

    let _ = std::fs::remove_dir_all(&app_dir);
}

#[test]
fn chirps_mysql_app_emits_sqlx_deps_and_locked_offline_lockfile() {
    let app_dir = make_temp_app_dir("chirps_mysql");
    let src = r##"
application "chirps_mysql", version: "0.1.0" do
  set :rust, :none
  use_layer :front, cache_mb: 0

  database :mysql, url: "mysql://root:pass@127.0.0.1:3306/chirps", env: "DATABASE_URL", pool: 32
  table :chirps do
    column :id, :i64, primary_key: true
    column :author_username, :string, null: false
    column :text, :text, null: false
    column :created_at, :timestamp, null: false
  end

  record :Chirp do
    field :id, :i64
    field :author_username, :string
    field :text, :string
    field :created_at, :string
  end

  query :find_chirp, args: { id: :i64 }, returns: :Chirp?, sql: "SELECT id, author_username, text, created_at FROM chirps WHERE id = :id"

  params :ChirpId do
    field :id, :i64, in: :path
  end

  get "/api/v1/chirps/:id", params: :ChirpId do
    c = db.find_chirp(id: params[:id])
    if c.nil?
      render json: { error: "not found" }, status: :not_found
    else
      render json: c
    end
  end
end
"##;
    let ir = compile("chirps_mysql.rbst", src).unwrap();
    assert!(ir.has_sql());
    assert_eq!(ir.sql.schema.as_ref().unwrap().tables.len(), 1);
    let files = emit_files(&ir);
    assert!(files["Cargo.toml"].contains("sqlx = { version = \"0.9\""));
    assert!(!files["Cargo.toml"].contains("rusqlite"));
    let lock = files.get("Cargo.lock").expect("MySQL Cargo.lock must be emitted");
    assert!(lock.contains("name = \"sqlx\"\nversion = \"0.9.1\""));
    assert!(!lock.contains("name = \"rusqlite\""));

    for (rel, content) in &files {
        let full = app_dir.join(rel);
        if let Some(p) = full.parent() { std::fs::create_dir_all(p).unwrap(); }
        std::fs::write(full, content).unwrap();
    }
    assert_cargo_locked_offline(&app_dir, "MySQL", lock);
    assert_cargo_check_deny_warnings(&app_dir, "MySQL");

    let _ = std::fs::remove_dir_all(&app_dir);
}

#[test]
fn non_sql_lockfile_pin_has_zero_sql_crate_leakage() {
    let lock = r2r_axum::lockfile::pin(
        "r2rkernel_org",
        "0.1.0",
        &["axum", "flate2", "serde", "serde_json", "tokio"],
    )
    .expect("non-SQL lockfile must pin");
    for forbidden in [
        "name = \"rusqlite\"",
        "name = \"libsqlite3-sys\"",
        "name = \"sqlx\"",
        "name = \"sqlx-core\"",
        "name = \"sqlx-mysql\"",
        "name = \"sqlx-postgres\"",
        "version = \"2.0.119\"",
        "version = \"0.52.0\"",
    ] {
        assert!(!lock.contains(forbidden), "unexpected SQL dep leakage: {forbidden}");
    }
}



#[test]
fn postgres_cache_jobs_emit_postgres_sqlx_and_merge_mysql_features() {
    let src = r##"
application "pg_wire", version: "0.1.0" do
  set :rust, :none
  set :jobs_backend, :postgres
  database :postgres, url: "postgres://u:p@127.0.0.1:5432/app", env: "DATABASE_URL", pool: 8
  table :notes do
    column :id, :i64, primary_key: true
    column :body, :string
  end
  record :Note do
    field :id, :i64
    field :body, :string
  end
  query :list_notes, args: {}, returns: list(:Note), sql: "SELECT id, body FROM notes ORDER BY id"
  execute :add_note, args: { body: :string }, sql: "INSERT INTO notes (body) VALUES (:body)"
  job :PingJob, queue: :default, retries: 2 do
    arg :msg, :string
  end
  cache :postgres, default_ttl: 60
  get "/notes" do
    render json: db.list_notes
  end
end
"##;
    let ir = compile("pg_wire.rbst", src).unwrap();
    assert_eq!(ir.sql.database.as_ref().unwrap().adapter, SqlAdapter::Postgres);
    let files = emit_files(&ir);
    let cargo = &files["Cargo.toml"];
    assert!(cargo.contains("\"postgres\""), "postgres feature missing: {cargo}");
    assert!(!cargo.contains("rusqlite"), "postgres app must not pull rusqlite: {cargo}");
    let pg_lock = files.get("Cargo.lock").expect("Postgres Cargo.lock must be emitted");
    assert!(pg_lock.contains("name = \"sqlx-postgres\"\nversion = \"0.9.1\""));
    assert!(!pg_lock.contains("name = \"sqlx-mysql\""), "Postgres-only lock must omit sqlx-mysql");
    let pg_dir = make_temp_app_dir("pg_wire_oracle");
    for (rel, content) in &files {
        let full = pg_dir.join(rel);
        if let Some(p) = full.parent() { std::fs::create_dir_all(p).unwrap(); }
        std::fs::write(full, content).unwrap();
    }
    assert_cargo_locked_offline(&pg_dir, "Postgres", pg_lock);
    assert_cargo_check_deny_warnings(&pg_dir, "Postgres");
    let _ = std::fs::remove_dir_all(&pg_dir);

    let main_rs = &files["src/main.rs"];
    assert!(main_rs.contains("db::open_db().await"));
    assert!(main_rs.contains("cache::SokuryuCache::new(db.pool().clone()"));
    assert!(main_rs.contains("jobs::DurableJobStore::new(db.pool().clone())"));
    assert!(files["src/db.rs"].contains("::sqlx::PgPool"));
    assert!(files["src/db.rs"].contains("$1"), "postgres placeholders must be $1..$N");

    // Mixed sqlx consumers: SQL adapter Postgres + jobs MySQL must keep both drivers.
    let mixed = r##"
application "mixed_sqlx", version: "0.1.0" do
  set :rust, :none
  set :jobs_backend, :mysql
  database :postgres, url: "postgres://u:p@127.0.0.1:5432/app", env: "DATABASE_URL"
  job :NoopJob, queue: :default do
    arg :msg, :string
  end
  cache :postgres
  get "/ping" do
    text("ok")
  end
end
"##;
    let mixed_ir = compile("mixed_sqlx.rbst", mixed).unwrap();
    let mixed_files = emit_files(&mixed_ir);
    let mixed_cargo = &mixed_files["Cargo.toml"];
    assert!(mixed_cargo.contains("\"mysql\""), "mysql feature dropped: {mixed_cargo}");
    assert!(mixed_cargo.contains("\"postgres\""), "postgres feature dropped: {mixed_cargo}");
    let mixed_lock = mixed_files.get("Cargo.lock").expect("Mixed sqlx Cargo.lock must be emitted");
    assert!(mixed_lock.contains("name = \"sqlx-postgres\"\nversion = \"0.9.1\""));
    assert!(mixed_lock.contains("name = \"sqlx-mysql\"\nversion = \"0.9.1\""));
}

#[test]
fn wave_b_zero_alloc_cache_key_etag_and_oncelock_settings() {
    let src = r##"
application "wave_b_opt", version: "0.1.0" do
  set :rust, :none
  setting :secret_key, env: "WAVE_B_SECRET_KEY", default: "0123456789abcdef0123456789abcdef"
  setting :site_name, env: "WAVE_B_SITE_NAME", default: "chirps"
  setting :max_items, env: "WAVE_B_MAX_ITEMS", type: :i64, default: 42
  setting :page_size, env: "WAVE_B_PAGE_SIZE", type: :i32, default: 10
  setting :ratio, env: "WAVE_B_RATIO", type: :f64, default: "1.5"
  setting :feature_flag, env: "WAVE_B_FLAG", type: :bool, default: true
  use_layer :front, cache_mb: 4
  cookies secret: :secret_key, format: :rails7

  get "/cached", cache: :private do
    render json: {
      site: setting(:site_name),
      max: setting(:max_items),
      page: setting(:page_size),
      ratio: setting(:ratio),
      flag: setting(:feature_flag),
      signed: cookie(:sid, signed: true) || "none"
    }
  end

  get "/etag-demo" do
    etag "\"v1\""
    text("ok")
  end
end
"##;
    let ir = compile("wave_b_opt.rbst", src).unwrap();
    let mut files = emit_files(&ir);

    let cache_rs = &files["src/response_cache.rs"];
    assert!(cache_rs.contains("fn fnv_update(hash: &mut u64, bytes: &[u8])"));
    assert!(cache_rs.contains("eq_ignore_ascii_case(b\"gzip\")"));
    assert!(!cache_rs.contains("fn fnv_hex("));
    assert!(!cache_rs.contains("to_ascii_lowercase().contains(\"gzip\")"));

    let cp5c_rs = &files["src/cp5c_rt.rs"];
    assert!(cp5c_rs.contains("ETAG_ROUTES.iter().find(|(p, _)| route_pattern_matches(p, req.uri().path()))"));
    assert!(!cp5c_rs.contains("req.uri().path().to_string()"));

    let routes_rs = &files["src/routes.rs"];
    assert!(routes_rs.contains("#[cfg(not(test))]"));
    assert!(routes_rs.contains("std::sync::OnceLock<i64>"));
    assert!(routes_rs.contains("std::sync::OnceLock<String>"));
    assert!(routes_rs.contains("#[cfg(test)]"));

    let crypto_rs = &files["src/rails_crypto.rs"];
    assert!(crypto_rs.contains("#[cfg(not(test))]"));
    assert!(crypto_rs.contains("OnceLock<std::sync::RwLock<std::collections::HashMap<String, Vec<u8>>>>"));
    assert!(crypto_rs.contains("#[cfg(test)]"));

    let app_dir = make_temp_app_dir("wave_b_opt");
    for (rel, content) in &files {
        let full = app_dir.join(rel);
        if let Some(p) = full.parent() { std::fs::create_dir_all(p).unwrap(); }
        std::fs::write(full, content).unwrap();
    }
    assert_cargo_check_deny_warnings(&app_dir, "wave_b_opt");

    files.get_mut("src/main.rs").unwrap().push_str(WAVE_B_LIVE_TESTS);
    std::fs::write(app_dir.join("src/main.rs"), &files["src/main.rs"]).unwrap();
    let target_dir = common::shared_emitted_target_dir();
    let test_out = common::run_cargo_offline_first(&["test", "--locked"], &app_dir.join("Cargo.toml"), Some(&target_dir), true);
    let stdout = String::from_utf8_lossy(&test_out.stdout).to_string();
    let stderr = String::from_utf8_lossy(&test_out.stderr).to_string();
    if test_out.status.success() {
        let _ = std::fs::remove_dir_all(&app_dir);
    }
    assert!(test_out.status.success(), "wave_b_opt failed cargo test --locked:\n{stdout}\n{stderr}");
}

const WAVE_B_LIVE_TESTS: &str = r##"
#[cfg(test)]
mod wave_b_live_tests {
    use super::*;
    use std::io::{Read, Write};

    fn ref_fnv(gzip: bool, cookie: &str, turbo: &str, accept: &str) -> String {
        let mut v = Vec::new();
        v.push(if gzip { b'1' } else { b'0' });
        v.push(0);
        v.extend_from_slice(cookie.as_bytes());
        v.push(0);
        v.extend_from_slice(turbo.as_bytes());
        v.push(0);
        v.extend_from_slice(accept.as_bytes());
        let mut h: u64 = 0xcbf2_9ce4_8422_2325;
        for b in v { h ^= u64::from(b); h = h.wrapping_mul(0x0000_0100_0000_01b3); }
        format!("{h:016x}")
    }

    #[test]
    fn cache_key_matches_ref_and_case_insensitive_gzip() {
        let mut h1 = axum::http::HeaderMap::new();
        h1.insert(axum::http::header::COOKIE, "sid=abc".parse().unwrap());
        h1.insert("turbo-frame", "feed".parse().unwrap());
        h1.insert(axum::http::header::ACCEPT, "text/html".parse().unwrap());
        h1.insert(axum::http::header::ACCEPT_ENCODING, "br, GZip, deflate".parse().unwrap());
        let k1 = response_cache::cache_key("GET", "/posts", Some("p=2"), &h1);
        assert_eq!(k1, format!("GET /posts?p=2#{}", ref_fnv(true, "sid=abc", "feed", "text/html")));

        let mut h2 = h1.clone();
        h2.insert(axum::http::header::ACCEPT_ENCODING, "br".parse().unwrap());
        let k2 = response_cache::cache_key("GET", "/posts", None, &h2);
        assert_eq!(k2, format!("GET /posts?#{}", ref_fnv(false, "sid=abc", "feed", "text/html")));
        assert_ne!(k1, k2);
    }

    #[test]
    fn setting_secret_bytes_tracks_live_env_in_test_cfg() {
        let k = "WAVE_B_LIVE_SEC_TEST";
        std::env::remove_var(k);
        assert_eq!(rails_crypto::setting_secret_bytes(k, Some("def")), b"def");
        std::env::set_var(k, "");
        assert_eq!(rails_crypto::setting_secret_bytes(k, Some("def")), b"def");
        std::env::set_var(k, "override");
        assert_eq!(rails_crypto::setting_secret_bytes(k, Some("def")), b"override");
        std::env::remove_var(k);
    }

    #[tokio::test]
    async fn settings_live_env_and_etag_route_work_end_to_end() {
        std::env::set_var("WAVE_B_SITE_NAME", "custom-site");
        std::env::set_var("WAVE_B_MAX_ITEMS", "99");
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let app = routes::router().layer(axum::middleware::from_fn(cp5c_rt::etag_middleware));
        tokio::spawn(async move { let _ = axum::serve(listener, app).await; });
        let req_raw = |raw: String| tokio::task::spawn_blocking(move || {
            let mut s = std::net::TcpStream::connect(addr).unwrap();
            s.write_all(raw.as_bytes()).unwrap();
            let mut buf = Vec::new();
            s.read_to_end(&mut buf).unwrap();
            String::from_utf8_lossy(&buf).into_owned()
        });
        let r1 = req_raw("GET /cached HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n".to_string()).await.unwrap();
        assert!(r1.contains("\"site\":\"custom-site\""), "r1={r1}");
        assert!(r1.contains("\"max\":99"), "r1={r1}");
        std::env::set_var("WAVE_B_SITE_NAME", "");
        let r2 = req_raw("GET /cached HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n".to_string()).await.unwrap();
        assert!(r2.contains("\"site\":\"\""), "empty env preserves empty string: {r2}");
        std::env::remove_var("WAVE_B_SITE_NAME");
        std::env::remove_var("WAVE_B_MAX_ITEMS");
        let r3 = req_raw("GET /etag-demo HTTP/1.1\r\nHost: localhost\r\nIf-None-Match: \"v1\"\r\nConnection: close\r\n\r\n".to_string()).await.unwrap();
        assert!(r3.starts_with("HTTP/1.1 304"), "r3={r3}");
    }
}
"##;


#[test]
fn wave_c_runtime_perf_oracles() {
    let src = r##"
application "wave_c_opt", version: "0.1.0" do
  set :rust, :none
  setting :secret_key, env: "WAVE_C_SECRET_KEY", default: "0123456789abcdef0123456789abcdef"
  cookies secret: :secret_key, format: :rails7

  post "/plain" do
    render json: { plain: plain_text(params[:body]) }
  end
end
"##;
    let ir = compile("wave_c_opt.rbst", src).unwrap();
    let mut files = emit_files(&ir);

    let san_rs = &files["src/sanitizer.rs"];
    assert!(san_rs.contains("fn unescape_basic_html(s: &str) -> String"));
    assert!(san_rs.contains(".or_else(|| html.strip_prefix(\"<p>\").and_then(|s| s.strip_suffix(\"</p>\")))"));
    assert!(!san_rs.contains(".replace(\"&nbsp;\""));

    assert!(files["Cargo.toml"].contains("getrandom = \"0.3\""));
    let wr_rs = &files["src/web_runtime.rs"];
    assert!(wr_rs.contains("getrandom::fill"));
    assert!(!wr_rs.contains("URANDOM_BUF"));
    assert!(wr_rs.contains("fn r2r_fmt_utc_ms(ms: i64, iso: bool) -> String"));
    assert!(!wr_rs.contains("format!(\"{:02x}{:02x}"));

    let app_dir = make_temp_app_dir("wave_c_opt");
    for (rel, content) in &files {
        let full = app_dir.join(rel);
        if let Some(p) = full.parent() { std::fs::create_dir_all(p).unwrap(); }
        std::fs::write(full, content).unwrap();
    }
    assert_cargo_check_deny_warnings(&app_dir, "wave_c_opt");

    files.get_mut("src/main.rs").unwrap().push_str(WAVE_C_LIVE_TESTS);
    std::fs::write(app_dir.join("src/main.rs"), &files["src/main.rs"]).unwrap();
    let target_dir = common::shared_emitted_target_dir();
    let test_out = common::run_cargo_offline_first(&["test", "--locked"], &app_dir.join("Cargo.toml"), Some(&target_dir), true);
    let stdout = String::from_utf8_lossy(&test_out.stdout).to_string();
    let stderr = String::from_utf8_lossy(&test_out.stderr).to_string();
    if test_out.status.success() {
        let _ = std::fs::remove_dir_all(&app_dir);
    }
    assert!(test_out.status.success(), "wave_c_opt failed cargo test --locked:\n{stdout}\n{stderr}");
}

const WAVE_C_LIVE_TESTS: &str = r##"
#[cfg(test)]
mod wave_c_live_tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn plain_text_single_pass_and_fast_paths() {
        assert_eq!(sanitizer::plain_text("  hello world  "), "hello world");
        assert_eq!(sanitizer::plain_text("<div>  fast div  </div>"), "fast div");
        assert_eq!(sanitizer::plain_text("<p>  fast paragraph  </p>"), "fast paragraph");
        assert_eq!(sanitizer::plain_text("<p><span>nested</span></p>"), "nested");
        assert_eq!(
            sanitizer::plain_text("<p>a&nbsp;b &lt;c&gt; &quot;d&quot; &#39;e&#39; &#x27;f&#x27; &amp; g</p>"),
            "a\u{a0}b <c> \"d\" 'e' 'f' & g"
        );
        assert_eq!(
            sanitizer::plain_text("<p>&amp;lt;script&amp;gt; &amp;amp; &amp;nbsp;</p>"),
            "&lt;script&gt; &amp; &nbsp;"
        );
        assert_eq!(sanitizer::plain_text("<p>&unknown; &amp;</p>"), "&unknown; &");
        assert_eq!(sanitizer::plain_text("  &nbsp;  "), "\u{a0}");
        assert_eq!(sanitizer::plain_text("  &lt;x&gt;\t"), "<x>");
        assert_eq!(sanitizer::plain_text("<p>café &amp; crème</p>"), "café & crème");
    }

    #[test]
    fn random_uuid_and_token_format_and_uniqueness() {
        let mut uuids = HashSet::new();
        for _ in 0..300 {
            let u = web_runtime::r2r_random_uuid();
            assert_eq!(u.len(), 36, "uuid={u}");
            let b = u.as_bytes();
            for (i, &c) in b.iter().enumerate() {
                if matches!(i, 8 | 13 | 18 | 23) {
                    assert_eq!(c, b'-', "uuid={u}");
                } else {
                    assert!(c.is_ascii_digit() || (b'a'..=b'f').contains(&c), "non-hex in {u}");
                }
            }
            assert_eq!(b[14], b'4', "v4 version nibble in {u}");
            assert!(matches!(b[19], b'8' | b'9' | b'a' | b'b'), "RFC 4122 variant nibble in {u}");
            assert!(uuids.insert(u), "duplicate uuid");
        }
        let mut tokens = HashSet::new();
        for _ in 0..100 {
            let t = web_runtime::r2r_random_token();
            assert_eq!(t.len(), 32, "token={t}");
            assert!(t.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_'), "token={t}");
            assert!(tokens.insert(t), "duplicate token");
        }
        for _ in 0..40 {
            let code = web_runtime::r2r_random_code(128, 0);
            assert_eq!(code.len(), 128);
        }
    }

    #[test]
    fn utc_now_and_utc_ago_exact_formatting() {
        let epoch = web_runtime::R2rUtcNow { ms: 0 };
        assert_eq!(epoch.to_s(), "1970-01-01 00:00:00.000");
        assert_eq!(epoch.iso8601(), "1970-01-01T00:00:00.000Z");

        let leap = web_runtime::R2rUtcNow { ms: 1_709_210_096_789 };
        assert_eq!(leap.to_s(), "2024-02-29 12:34:56.789");
        assert_eq!(leap.iso8601(), "2024-02-29T12:34:56.789Z");

        let pre = web_runtime::R2rUtcNow { ms: -1 };
        assert_eq!(pre.to_s(), "1969-12-31 23:59:59.999");
        assert_eq!(pre.iso8601(), "1969-12-31T23:59:59.999Z");

        let y9999 = web_runtime::R2rUtcNow { ms: 253_402_300_799_999 };
        assert_eq!(y9999.to_s(), "9999-12-31 23:59:59.999");
        assert_eq!(y9999.iso8601(), "9999-12-31T23:59:59.999Z");

        let y10000 = web_runtime::R2rUtcNow { ms: 253_402_300_800_000 };
        assert_eq!(y10000.to_s(), "10000-01-01 00:00:00.000");
        assert_eq!(y10000.iso8601(), "10000-01-01T00:00:00.000Z");

        let ago = web_runtime::r2r_utc_ago(3600);
        assert_eq!(ago.len(), 23, "ago={ago}");
        let ab = ago.as_bytes();
        assert_eq!((ab[4], ab[7], ab[10], ab[13], ab[16], ab[19]), (b'-', b'-', b' ', b':', b':', b'.'));
        assert_eq!(web_runtime::r2r_utc_ago(i64::MAX), "1970-01-01 00:00:00.000");
        let future = web_runtime::r2r_utc_ago(i64::MIN);
        assert!(future.len() >= 23, "future={future}");
    }
}
"##;
