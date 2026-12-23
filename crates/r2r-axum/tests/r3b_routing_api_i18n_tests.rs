//! Wave R3b executable-oracle & negative tests for Sokuryu Routing, `set :api_only, true`, and `r2r-i18n`.

use crate::common;

use r2r_axum::{compile, emit_files};
use std::path::{Path, PathBuf};

fn write_file(root: &Path, rel: &str, body: &str) {
    let full = root.join(rel);
    if let Some(p) = full.parent() {
        std::fs::create_dir_all(p).unwrap();
    }
    std::fs::write(full, body).unwrap();
}

fn make_temp_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("r2r_r3b_{tag}_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn err_text(src: &str) -> String {
    compile("config/application.rbst", src).unwrap_err().to_string()
}

#[test]
fn negative_constraints_concerns_redirects_and_api_only_errors() {
    for bad_rx in [
        r#"application "c1" do get "/p/:id", constraints: { id: // } do text "x" end end"#,
        r#"application "c2" do get "/p/:id", constraints: { id: "(\\d+" } do text "x" end end"#,
        r#"application "c3" do get "/p/:id", constraints: { id: "[0-9" } do text "x" end end"#,
        r#"application "c4" do get "/p/:id", constraints: { id: "\\d{1,2" } do text "x" end end"#,
        r#"application "c5" do get "/p/:id", constraints: { id: /(\d+)\1/ } do text "x" end end"#,
        r#"application "c6" do constraints(host: 123) do get "/p" do text "x" end end end"#,
        r#"application "c7" do constraints(id: /\d+/) end"#,
    ] {
        let err = err_text(bad_rx);
        assert!(err.contains("E-AXUM-ROUTE-CONSTRAINT"), "expected E-AXUM-ROUTE-CONSTRAINT, got: {err}");
    }

    let unk_concern = err_text(r#"application "uc" do concerns :missing end"#);
    assert!(unk_concern.contains("E-AXUM-ROUTE-CONCERN"), "got: {unk_concern}");

    let cyc_concern = err_text(r#"
application "cc" do
  concern :a do concerns :b end
  concern :b do concerns :a end
  concerns :a
end
"#);
    assert!(cyc_concern.contains("E-AXUM-ROUTE-CONCERN"), "got: {cyc_concern}");

    for bad_redir in [
        r#"application "r1" do get "/old", to: redirect("/new", status: 200) end"#,
        r#"application "r2" do get "/old", to: redirect("/new", status: 303) end"#,
        r#"application "r3" do get "/old", to: redirect("") end"#,
        r#"application "r4" do get "/old/:id", to: redirect("/new/%{missing}") end"#,
    ] {
        let err = err_text(bad_redir);
        assert!(err.contains("E-AXUM-ROUTE-REDIRECT"), "expected E-AXUM-ROUTE-REDIRECT, got: {err}");
    }

    for bad_views in [
        r#"application "v1" do set :api_only, true; layout :main, template: "x" end"#,
        r#"application "v2" do set :api_only, true; view :home, template: "x" end"#,
        r#"application "v3" do set :api_only, true; set :views, "app/views" end"#,
    ] {
        let err = err_text(bad_views);
        assert!(err.contains("E-API-ONLY-VIEWS"), "expected E-API-ONLY-VIEWS, got: {err}");
    }

    for bad_flash in [
        r#"application "f1" do set :api_only, true; flash cookie: :_f end"#,
        r#"application "f2" do set :api_only, true; get "/f" do text(flash[:notice] || "") end end"#,
    ] {
        let err = err_text(bad_flash);
        assert!(err.contains("E-API-ONLY-FLASH"), "expected E-API-ONLY-FLASH, got: {err}");
    }
}

#[test]
fn api_only_manifest_omits_views_csrf_ring_base64_and_emits_i18n() {
    let root = make_temp_dir("api_manifest");
    write_file(&root, "app/views/ignored.html", "<h1>Should not load</h1>");
    write_file(&root, "config/locales/en.yml", "en:\n  hello: \"hi\"\n");
    let app_src = r##"
application "api_only_manifest", version: "0.1.0" do
  set :rust, :none
  set :api_only, true
  set :locales, "config/locales"
  use_layer :csrf
  get "/hi" do
    render json: { msg: t("hello") }
  end
  get "/items/:id", constraints: { id: /\d+/ } do
    render json: { id: params[:id] }
  end
end
"##;
    let cfg = root.join("config/application.rbst");
    write_file(&root, "config/application.rbst", app_src);
    let ir = compile(cfg.to_str().unwrap(), app_src).expect("compile api_only");
    let files = emit_files(&ir);
    let _ = std::fs::remove_dir_all(&root);
    assert!(!files.contains_key("src/views.rs"), "api_only must skip src/views.rs");
    assert!(files.contains_key("src/i18n.rs"), "api_only with locales must emit src/i18n.rs");
    let main_rs = &files["src/main.rs"];
    assert!(!main_rs.contains("init_csrf_key"), "api_only must skip init_csrf_key:\n{main_rs}");
    let cargo = &files["Cargo.toml"];
    assert!(!cargo.contains("ring ="), "api_only without crypto must skip ring:\n{cargo}");
    assert!(!cargo.contains("base64 ="), "api_only without crypto must skip base64:\n{cargo}");
    assert!(cargo.contains("regex ="), "segment constraint must include regex:\n{cargo}");
}

#[test]
fn r3b_routing_api_i18n_live_http_e2e_locked_offline() {
    let root = make_temp_dir("e2e_app");
    write_file(&root, "config/locales/en.yml", concat!(
        "en:\n",
        "  hello: \"Hello %{name}\"\n",
        "  items:\n",
        "    zero: \"No items\"\n",
        "    one: \"%{count} item\"\n",
        "    other: \"%{count} items\"\n",
    ));
    write_file(&root, "config/locales/fr.yml", concat!(
        "fr:\n",
        "  hello: \"Bonjour %{name}\"\n",
        "  items:\n",
        "    one: \"%{count} article\"\n",
        "    other: \"%{count} articles\"\n",
    ));
    write_file(&root, "config/locales/ru.yml", concat!(
        "ru:\n",
        "  hello: \"Привет %{name}\"\n",
        "  items:\n",
        "    one: \"%{count} элемент\"\n",
        "    few: \"%{count} элемента\"\n",
        "    many: \"%{count} элементов\"\n",
        "    other: \"%{count} элемента\"\n",
    ));
    let app_src = r##"
application "r3b_routing_e2e", version: "0.1.0" do
  set :rust, :none
  set :api_only, true
  set :format_extensions, true
  set :locales, "config/locales"
  use_layer :csrf

  database :sqlite, path: ":memory:"
  create_table :widgets do |t|
    t.string :name, null: false
  end
  concern :Auditable do
    scope :named, -> { where(name: "ok") }
  end
  model :Widget, table: :widgets do
    include :Auditable
  end

  concern :commentable do
    resources :comments, only: [:index, :show]
  end

  controller :home do
    def index
      render json: { home: true }
    end
  end
  controller :posts do
    def show
      render json: { post_id: params[:id] }
    end
  end
  controller :articles do
    def index
      render json: { articles: true }
    end
  end
  controller :comments do
    def index
      render json: { post_id: params[:post_id], article_id: params[:article_id] }
    end
    def show
      render json: { comment_id: params[:id] }
    end
  end
  controller :topics do
    def index
      render json: { topics: true }
    end
  end
  controller :replies do
    def index
      render json: { replies_for: params[:topic_id] }
    end
    def show
      render json: { reply_id: params[:id] }
    end
  end

  root "home#index"
  get "/old/:id", to: redirect("/new/%{id}", status: 302)
  get "/legacy", to: redirect("/home")

  constraints(id: /\d+/) do
    get "/posts/:id", to: "posts#show"
  end
  constraints(host: "api.example.com") do
    get "/host-check" do render json: { host: "ok" } end
  end
  constraints(subdomain: "v2") do
    get "/sub-check" do render json: { sub: "v2" } end
  end
  constraints(header: { "X-Api-Version" => "2" }) do
    get "/hdr-check" do render json: { ver: 2 } end
  end

  resources :articles, only: [:index], concerns: :commentable
  resources :posts, only: [], shallow: true do
    resources :comments, only: [:index, :show]
  end
  shallow do
    resources :topics, only: [:index] do
      resources :replies, only: [:index, :show]
    end
  end

  params :GreetQ do
    field :count, :i64, in: :query
  end
  get "/greet", params: :GreetQ do
    render json: {
      greeting: t("hello", name: "Ada"),
      items: t("items", count: params[:count]),
      date: l("2026-12-18", format: :short),
      num: l("1234.5", format: :number)
    }
  end
  get "/feed" do
    render json: { feed: true }
  end
  get "/negotiate" do
    respond_to do |format|
      format.json { render json: { fmt: "json" } }
      format.xml { render xml: "<fmt>xml</fmt>" }
    end
  end
  post "/api_echo" do
    render json: { posted: true }
  end
end
"##;
    let cfg = root.join("config/application.rbst");
    write_file(&root, "config/application.rbst", app_src);
    let ir = compile(cfg.to_str().unwrap(), app_src).expect("compile e2e");
    let mut files = emit_files(&ir);
    let _ = std::fs::remove_dir_all(&root);
    assert!(!files.contains_key("src/views.rs"));
    assert!(files.contains_key("src/i18n.rs"));
    assert!(!files["src/main.rs"].contains("init_csrf_key"));
    files.get_mut("src/main.rs").unwrap().push_str(LIVE_ORACLE);

    let out_dir = make_temp_dir("e2e_out");
    for (rel, content) in &files {
        write_file(&out_dir, rel, content);
    }
    let target_dir = common::shared_emitted_target_dir();
    let out = common::run_cargo_offline_first(&["test", "--locked"], &out_dir.join("Cargo.toml"), Some(&target_dir), true);
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    if out.status.success() {
        let _ = std::fs::remove_dir_all(&out_dir);
    }
    assert!(out.status.success(), "r3b routing/api/i18n live oracle failed:\nSTDOUT:\n{stdout}\nSTDERR:\n{stderr}");
}

const LIVE_ORACLE: &str = r##"
#[cfg(test)]
mod r3b_live_oracle {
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
    fn req(addr: std::net::SocketAddr, method: &str, path: &str, host: &str, hdrs: &str) -> (u16, String, String) {
        raw_req(addr, &format!("{method} {path} HTTP/1.1\r\nHost: {host}\r\n{hdrs}Connection: close\r\n\r\n"))
    }
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn routing_api_only_and_i18n_http_roundtrip() {
        let mut db_h = db::open_db().await.unwrap();
        db::run_migrations(&mut db_h).await.unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let app = layers::apply_layers(routes::router(std::sync::Arc::new(db_h)));
        tokio::spawn(async move { let _ = axum::serve(listener, app).await; });

        assert_eq!(req(addr, "GET", "/", "localhost", "").0, 200);
        let (st, _, b) = req(addr, "GET", "/posts/42", "localhost", "");
        assert_eq!(st, 200); assert!(b.contains("42"), "b={b}");
        assert_eq!(req(addr, "GET", "/posts/abc", "localhost", "").0, 404);

        assert_eq!(req(addr, "GET", "/host-check", "api.example.com:8080", "").0, 200);
        assert_eq!(req(addr, "GET", "/host-check", "other.example.com", "").0, 404);
        assert_eq!(req(addr, "GET", "/sub-check", "v2.example.com", "").0, 200);
        assert_eq!(req(addr, "GET", "/sub-check", "v1.example.com", "").0, 404);
        assert_eq!(req(addr, "GET", "/hdr-check", "localhost", "X-Api-Version: 2\r\n").0, 200);
        assert_eq!(req(addr, "GET", "/hdr-check", "localhost", "X-Api-Version: 1\r\n").0, 404);
        assert_eq!(req(addr, "GET", "/hdr-check", "localhost", "").0, 404);

        assert_eq!(req(addr, "GET", "/articles", "localhost", "").0, 200);
        let (st, _, b) = req(addr, "GET", "/articles/7/comments", "localhost", "");
        assert_eq!(st, 200); assert!(b.contains("7"), "b={b}");
        assert_eq!(req(addr, "GET", "/articles/7/comments/3", "localhost", "").0, 200);

        let (st, _, b) = req(addr, "GET", "/posts/5/comments", "localhost", "");
        assert_eq!(st, 200); assert!(b.contains("5"), "b={b}");
        let (st, _, b) = req(addr, "GET", "/comments/9", "localhost", "");
        assert_eq!(st, 200); assert!(b.contains("9"), "b={b}");
        assert_eq!(req(addr, "GET", "/posts/5/comments/9", "localhost", "").0, 404);

        assert_eq!(req(addr, "GET", "/topics/3/replies", "localhost", "").0, 200);
        assert_eq!(req(addr, "GET", "/replies/8", "localhost", "").0, 200);
        assert_eq!(req(addr, "GET", "/topics/3/replies/8", "localhost", "").0, 404);

        let (st, hdrs, _) = req(addr, "GET", "/old/77", "localhost", "");
        assert_eq!(st, 302); assert!(hdrs.contains("location: /new/77"), "hdrs={hdrs}");
        let (st, hdrs, _) = req(addr, "GET", "/legacy", "localhost", "");
        assert_eq!(st, 301); assert!(hdrs.contains("location: /home"), "hdrs={hdrs}");

        let (st, _, en0) = req(addr, "GET", "/greet?count=0", "localhost", "");
        assert_eq!(st, 200);
        assert!(en0.contains("Hello Ada") && en0.contains("No items") && en0.contains("Dec 18") && en0.contains("1,234.5"), "en0={en0}");
        let (st, _, ru2) = req(addr, "GET", "/greet?count=2", "localhost", "Accept-Language: ru\r\n");
        assert_eq!(st, 200); assert!(ru2.contains("2 элемента") && ru2.contains("Привет Ada"), "ru2={ru2}");
        let (st, _, ru5) = req(addr, "GET", "/greet?count=5", "localhost", "Accept-Language: ru\r\n");
        assert_eq!(st, 200); assert!(ru5.contains("5 элементов"), "ru5={ru5}");
        let (st, _, fr1) = req(addr, "GET", "/greet?count=1&locale=fr", "localhost", "Accept-Language: ru\r\n");
        assert_eq!(st, 200); assert!(fr1.contains("1 article") && fr1.contains("Bonjour Ada"), "fr1={fr1}");

        assert_eq!(req(addr, "GET", "/feed.xml", "localhost", "").0, 200);
        let (st, _, b) = req(addr, "GET", "/negotiate", "localhost", "Accept: */*\r\n");
        assert_eq!(st, 200); assert!(b.contains("json"), "api_only default format should be json: b={b}");
        let (st, _, b) = req(addr, "GET", "/negotiate", "localhost", "Accept: application/xml\r\n");
        assert_eq!(st, 200); assert!(b.contains("<fmt>xml</fmt>"), "b={b}");
        let (st, _, b) = req(addr, "GET", "/negotiate.xml", "localhost", "");
        assert_eq!(st, 200); assert!(b.contains("<fmt>xml</fmt>"), "b={b}");
        assert_eq!(req(addr, "POST", "/api_echo", "localhost", "Content-Length: 0\r\n").0, 200);
    }
}
"##;
