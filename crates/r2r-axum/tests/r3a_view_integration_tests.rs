//! Executable-oracle integration tests for Wave R3a ActionView bridge in r2r-axum.

use crate::common;

use r2r_axum::{compile, emit};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

static SEQ: AtomicUsize = AtomicUsize::new(0);

fn make_temp_dir(tag: &str) -> PathBuf {
    let n = SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("r2r_r3a_axum_{tag}_{}_{n}", std::process::id()));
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

fn write_locales(root: &Path) {
    write_file(root, "config/locales/en.yml", "en:\n  items:\n    zero: \"No items\"\n    one: \"%{count} item\"\n    other: \"%{count} items\"\n");
    write_file(root, "config/locales/fr.yml", "fr:\n  items:\n    one: \"%{count} article\"\n    other: \"%{count} articles\"\n");
    write_file(root, "config/locales/ru.yml", "ru:\n  items:\n    one: \"%{count} элемент\"\n    few: \"%{count} элемента\"\n    many: \"%{count} элементов\"\n    other: \"%{count} элемента\"\n");
}

fn write_views(root: &Path) {
    write_file(root, "app/views/posts_form.html", concat!(
        r#"{% form_with model: post, url: "/posts", method: :post do |f| %}"#, 
        r#"{{ f.label :title }}{{ f.text_field :title }}{{ f.errors :title }}"#, 
        r#"{{ f.text_area :body }}{{ f.errors :body }}"#, 
        r#"{{ f.check_box :published }}{{ f.submit "Publish" }}{% endform_with %}"#, 
        r#"<p class="err-summary">{{ errors }}</p>"#, 
    ));
    write_file(root, "app/views/cached_box.html", concat!(
        r#"{% cache cache_key, expires_in: 60 %}<span class="frag">{{ payload }}</span>{% endcache %}"#, 
        r#"{% cache "plain_hero", skip_digest: true %}<b>{{ payload }}</b>{% endcache %}"#, 
    ));
}

fn build_app_source(cache_decl: &str, extra_layer: &str) -> String {
    format!(r##"application "r3a_view_csrf", version: "0.1.0" do
  set :rust, :none
  database :sqlite, path: ":memory:"
  {cache_decl}
  {extra_layer}

  create_table :posts do |t|
    t.string :title, null: false
    t.text :body, null: false
    t.boolean :published, null: false
    t.timestamps
  end

  model :Post, table: :posts do
    validates :title, presence: true
    validates :body, length: {{ minimum: 5 }}
  end

  params :CacheQuery do
    field :key, :string, in: :query
    field :v, :string, in: :query
  end

  get "/posts/new" do
    post = Post.new(id: 0, title: "Draft", body: "Body text", published: true, created_at: "2026-12-18", updated_at: "2026-12-18")
    tracked = post.track
    render :posts_form, status: 200, locals: {{ post: tracked, errors: tracked.errors }}
  end

  get "/cached", params: :CacheQuery do
    render :cached_box, status: 200, locals: {{ cache_key: params[:key], payload: params[:v] }}
  end
end
"##)
}

#[test]
fn actionview_codegen_wires_form_model_errors_locale_csrf_and_fragment_cache() {
    let app = make_temp_dir("codegen_csrf");
    write_locales(&app);
    write_views(&app);
    let app_src = build_app_source("cache :memory", "use_layer :csrf");
    let cfg = app.join("config/application.rbst");
    write_file(&app, "config/application.rbst", &app_src);
    let ir = compile(cfg.to_str().unwrap(), &app_src).expect("compile actionview app with csrf");
    let files = emit::files(&ir);
    let main_rs = files.get("src/main.rs").expect("main.rs");
    let routes_rs = files.get("src/routes.rs").expect("routes.rs");
    assert!(main_rs.contains("crate::views::set_fragment_cache_hooks("), "main.rs must wire fragment cache hooks");
    assert!(main_rs.contains("crate::cache::global().read_raw(k)"), "main.rs must wire read_raw");
    assert!(main_rs.contains("crate::cache::global().write_raw(k, v.to_string(), ttl)"), "main.rs must wire write_raw");
    for r in &ir.routes {
        let label = format!("{} {}", r.method.as_upper(), r.path);
        assert!(!routes_rs.contains(&format!("into_response(\"{label}\")")), "route fell back to stub: {label}");
    }
    assert!(routes_rs.contains("errors.__json"), "routes.rs must pass errors.__json");
    assert!(routes_rs.contains("__errors_json"), "routes.rs must pass __errors_json");
    assert!(routes_rs.contains("post.title"), "routes.rs must pass dotted ModelRow fields");
    assert!(routes_rs.contains(").record;"), "routes.rs must unwrap TrackedModelRow .record");
    assert!(routes_rs.contains("\"__locale\""), "routes.rs must inject __locale");
    assert!(routes_rs.contains("\"__csrf_token\""), "routes.rs must inject __csrf_token");
    assert!(routes_rs.contains("csrf_ext: Option<axum::Extension<crate::layers::CsrfToken>>"), "routes.rs must extract csrf_ext");
    let _ = std::fs::remove_dir_all(&app);

    let pg_app = make_temp_dir("codegen_pg_cache");
    write_locales(&pg_app);
    write_views(&pg_app);
    let pg_src = build_app_source("cache :postgres", "");
    let pg_cfg = pg_app.join("config/application.rbst");
    write_file(&pg_app, "config/application.rbst", &pg_src);
    let pg_ir = compile(pg_cfg.to_str().unwrap(), &pg_src).expect("compile pg cache app");
    let pg_files = emit::files(&pg_ir);
    let pg_main = pg_files.get("src/main.rs").expect("pg main.rs");
    assert!(!pg_main.contains("set_fragment_cache_hooks"), "async Postgres cache must not register sync fragment cache hooks");
    let _ = std::fs::remove_dir_all(&pg_app);
}

#[test]
fn r3a_actionview_csrf_and_sqlite_cache_live_e2e_locked_offline() {
    let app = make_temp_dir("csrf_sqlite_app");
    write_locales(&app);
    write_views(&app);
    let app_src = build_app_source("cache :sqlite", "use_layer :csrf");
    let cfg = app.join("config/application.rbst");
    write_file(&app, "config/application.rbst", &app_src);
    let ir = compile(cfg.to_str().unwrap(), &app_src).expect("compile csrf sqlite cache e2e app");
    let mut files = emit::files(&ir);
    assert!(files["src/main.rs"].contains("crate::views::set_fragment_cache_hooks("));
    files.get_mut("src/main.rs").unwrap().push_str(LIVE_CSRF_SQLITE_TESTS);
    let out_dir = make_temp_dir("emitted_csrf_sqlite");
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
    assert!(out.status.success(), "csrf+sqlite cache E2E failed:\nSTDOUT:\n{stdout}\nSTDERR:\n{stderr}");
}

const LIVE_CSRF_SQLITE_TESTS: &str = r##"
#[cfg(test)]
mod r3a_csrf_sqlite_live {
    use super::*;
    use std::io::{Read as _, Write as _};

    fn get(addr: std::net::SocketAddr, path: &str) -> (u16, String) {
        let mut s = std::net::TcpStream::connect(addr).unwrap();
        let req = format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
        s.write_all(req.as_bytes()).unwrap();
        let mut buf = Vec::new();
        s.read_to_end(&mut buf).unwrap();
        let raw = String::from_utf8_lossy(&buf).into_owned();
        let (head, body) = raw.split_once("\r\n\r\n").unwrap_or((&raw, ""));
        let st = head.lines().next().unwrap_or("").split_whitespace().nth(1).and_then(|x| x.parse().ok()).unwrap_or(0);
        (st, body.to_string())
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn csrf_token_and_sqlite_fragment_cache_e2e() {
        layers::init_csrf_key_from_bytes(b"0123456789abcdef0123456789abcdef").unwrap();
        let mut db = db::open_db().await.unwrap();
        db::run_migrations(&mut db).await.unwrap();
        db::prepare_all_queries(&mut db).await.unwrap();
        let t6_cache = cache::SokuryuCache::open(":memory:", cache::CACHE_DEFAULT_TTL_SECS).unwrap();
        cache::init_cache(t6_cache);
        views::set_fragment_cache_hooks(
            |k| cache::global().read_raw(k),
            |k, v, ttl| { let _ = cache::global().write_raw(k, v.to_string(), ttl); },
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let app = layers::apply_layers(routes::router(std::sync::Arc::new(db)));
        tokio::spawn(async move { let _ = axum::serve(listener, app).await; });

        let (st, html) = get(addr, "/posts/new");
        assert_eq!(st, 200, "html={html}");
        let needle = "<input type=\"hidden\" name=\"authenticity_token\" value=\"";
        let start = html.find(needle).expect("missing authenticity_token input") + needle.len();
        let end = html[start..].find('"').expect("unclosed value attr");
        assert!(end >= 16, "expected non-empty CSRF token, got `{}`", &html[start..start + end]);
        assert!(html.contains(r#"value="Draft""#), "TrackedModelRow must pre-populate title: {html}");

        let (st, c1) = get(addr, "/cached?key=sq&v=one");
        assert_eq!(st, 200);
        assert_eq!(c1, "<span class=\"frag\">one</span><b>one</b>");
        assert_eq!(cache::global().read_raw("plain_hero").as_deref(), Some("<b>one</b>"));
        let (st, c2) = get(addr, "/cached?key=sq&v=two");
        assert_eq!(st, 200);
        assert_eq!(c2, "<span class=\"frag\">one</span><b>one</b>");
    }
}
"##;
