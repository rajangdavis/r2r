use r2r_axum::{compile, emit_files};
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

fn make_temp_dir(prefix: &str) -> PathBuf {
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let id = SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("r2r_axum_web_{prefix}_{}_{}", std::process::id(), id));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn zero_diff_plain_app_emits_no_web_runtime_or_crypto_deps() {
    let src = r##"
application "plain_app", version: "0.1.0" do
  set :rust, :none
  get "/ping" do
    render plain: "pong"
  end
end
"##;
    let ir = compile("plain_app.rbst", src).unwrap();
    let files = emit_files(&ir);
    assert!(!files.contains_key("src/web_runtime.rs"));
    let cargo = &files["Cargo.toml"];
    assert!(!cargo.contains("ring"));
    assert!(!cargo.contains("base64"));
    assert!(!cargo.contains("tower"));
    assert!(!cargo.contains("bytes"));
}

#[test]
fn resources_resource_scope_namespace_member_collection_and_helpers() {
    let src = r##"
application "rest_demo", version: "0.1.0" do
  controller "Posts" do
    before_action :require_auth, only: [:create, :update, :destroy]
    def index
      render plain: "posts"
    end
    def new
      render plain: "new"
    end
    def create
      render plain: "created"
    end
    def show
      render plain: params[:id]
    end
    def edit
      render plain: "edit"
    end
    def update
      render plain: "updated"
    end
    def destroy
      head :no_content
    end
    def preview
      render plain: "preview"
    end
    def search
      render plain: "search"
    end
    private
    def require_auth
      return head(:unauthorized) unless session[:user]
    end
  end

  controller "Comments" do
    def index
      render plain: params[:post_id]
    end
  end

  controller "Session" do
    def show
      render plain: "sess"
    end
    def create
      render plain: "login"
    end
    def destroy
      head :no_content
    end
  end

  controller "Admin::Users" do
    def index
      render plain: "admin_users"
    end
  end

  resources :posts do
    resources :comments, only: [:index]
    member do
      get :preview
    end
    collection do
      get :search
    end
  end

  resource :session, only: [:show, :create, :destroy]

  namespace :admin do
    resources :users, only: [:index]
  end
end
"##;
    let ir = compile("rest_demo.rbst", src).unwrap();
    let paths: Vec<(String, String)> = ir.routes.iter().map(|r| (r.method.as_upper().to_string(), r.path.clone())).collect();
    assert!(paths.contains(&("GET".into(), "/posts".into())));
    assert!(paths.contains(&("GET".into(), "/posts/new".into())));
    assert!(paths.contains(&("POST".into(), "/posts".into())));
    assert!(paths.contains(&("GET".into(), "/posts/:id".into())));
    assert!(paths.contains(&("GET".into(), "/posts/:id/edit".into())));
    assert!(paths.contains(&("PATCH".into(), "/posts/:id".into())));
    assert!(paths.contains(&("PUT".into(), "/posts/:id".into())));
    assert!(paths.contains(&("DELETE".into(), "/posts/:id".into())));
    assert!(paths.contains(&("GET".into(), "/posts/:id/preview".into())));
    assert!(paths.contains(&("GET".into(), "/posts/search".into())));
    assert!(paths.contains(&("GET".into(), "/posts/:post_id/comments".into())));
    assert!(paths.contains(&("GET".into(), "/session".into())));
    assert!(paths.contains(&("POST".into(), "/session".into())));
    assert!(paths.contains(&("DELETE".into(), "/session".into())));
    assert!(paths.contains(&("GET".into(), "/admin/users".into())));

    let files = emit_files(&ir);
    let routes_rs = &files["src/routes.rs"];
    assert!(routes_rs.contains("pub fn posts_path() -> &'static str"));
    assert!(routes_rs.contains("pub fn post_path(id: impl std::fmt::Display) -> String"));
    assert!(routes_rs.contains("pub fn edit_post_path(id: impl std::fmt::Display) -> String"));
    assert!(routes_rs.contains("pub fn new_post_path() -> &'static str"));
    assert!(routes_rs.contains("pub fn post_comments_path(post_id: impl std::fmt::Display) -> String"));
    assert!(routes_rs.contains("pub fn preview_post_path(id: impl std::fmt::Display) -> String"));
    assert!(routes_rs.contains("pub fn search_posts_path() -> &'static str"));
    assert!(routes_rs.contains("pub fn admin_users_path() -> &'static str"));
}

#[test]
fn controller_and_resource_compile_time_refusals() {
    let bad_unknown_action = r##"
application "bad1" do
  controller "Posts" do
    def index
      render plain: "ok"
    end
  end
  resources :posts, only: [:bogus]
end
"##;
    let err = compile("bad1.rbst", bad_unknown_action).unwrap_err().to_string();
    assert!(err.contains("E-AXUM-CTRL"), "got: {err}");

    let bad_both = r##"
application "bad2" do
  controller "Posts" do
    def index
      render plain: "ok"
    end
  end
  resources :posts, only: [:index], except: [:show]
end
"##;
    let err = compile("bad2.rbst", bad_both).unwrap_err().to_string();
    assert!(err.contains("E-AXUM-CTRL"), "got: {err}");

    let bad_dup_def = r##"
application "bad3" do
  controller "Posts" do
    def index
      render plain: "a"
    end
    def index
      render plain: "b"
    end
  end
end
"##;
    let err = compile("bad3.rbst", bad_dup_def).unwrap_err().to_string();
    assert!(err.contains("E-AXUM-CTRL"), "got: {err}");

    let bad_cycle = r##"
application "bad4" do
  controller "Posts" do
    def a
      b
    end
    def b
      a
    end
  end
end
"##;
    let err = compile("bad4.rbst", bad_cycle).unwrap_err().to_string();
    assert!(err.contains("E-AXUM-CTRL") && err.contains("cyclic"), "got: {err}");

    let bad_missing_def = r##"
application "bad5" do
  controller "Posts" do
    def index
      render plain: "ok"
    end
  end
  resources :posts, only: [:index, :show]
end
"##;
    let err = compile("bad5.rbst", bad_missing_def).unwrap_err().to_string();
    assert!(err.contains("E-AXUM-CTRL") && err.contains("def show"), "got: {err}");

    let bad_before_unknown = r##"
application "bad6" do
  controller "Posts" do
    before_action :guard, only: [:nope]
    def index
      render plain: "ok"
    end
    def guard
      return head(:unauthorized) unless session[:user]
    end
  end
end
"##;
    let err = compile("bad6.rbst", bad_before_unknown).unwrap_err().to_string();
    assert!(err.contains("E-AXUM-CTRL"), "got: {err}");
}

#[test]
fn cookies_short_literal_secret_and_missing_locale_key_refused() {
    let short_secret = r##"
application "bad_secret" do
  setting :secret_key, env: "SECRET_KEY_BASE", secret: true, default: "too-short"
  cookies secret: :secret_key
  get "/" do
    render plain: "ok"
  end
end
"##;
    let err = compile("bad_secret.rbst", short_secret).unwrap_err().to_string();
    assert!(err.contains("E-AXUM-COOKIE") && err.contains("32 bytes"), "got: {err}");

    let dir = make_temp_dir("missing_loc");
    std::fs::create_dir_all(dir.join("config/locales")).unwrap();
    std::fs::create_dir_all(dir.join("app/views/home")).unwrap();
    std::fs::write(dir.join("config/locales/en.yml"), "en:
  home:
    index:
      title: Hello
").unwrap();
    std::fs::write(dir.join("app/views/home/index.html"), r#"<h1>{{ t ".missing_key" }}</h1>"#).unwrap();
    let app_src = r##"
application "loc_fail" do
  set :views, "app/views"
  set :locales, "config/locales"
  default_locale :en
  get "/" do
    render "home/index"
  end
end
"##;
    let app_path = dir.join("config/application.rbst");
    std::fs::write(&app_path, app_src).unwrap();
    let err = compile(app_path.to_str().unwrap(), app_src).unwrap_err().to_string();
    assert!(err.contains("E-HTML-LOCALE-KEY"), "got: {err}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn full_stack_web_app_live_compiled_locked_offline_http_e2e() {
    let dir = make_temp_dir("fullstack_e2e");
    std::fs::create_dir_all(dir.join("config/locales")).unwrap();
    std::fs::create_dir_all(dir.join("app/views/notes")).unwrap();

    std::fs::write(
        dir.join("config/locales/en.yml"),
        r#"en:
  notes:
    index:
      title: Notes Board
      welcome: "Hello, %{name}!"
      fallback_only: English Fallback
"#,
    ).unwrap();
    std::fs::write(
        dir.join("config/locales/es.yml"),
        r#"es:
  notes:
    index:
      title: Tablero de Notas
      welcome: "Hola, %{name}!"
"#,
    ).unwrap();
    std::fs::write(
        dir.join("app/views/notes/index.html"),
        r#"<h1>{{ t ".title" }}</h1><p>{{ t ".welcome", name: user }}</p><p>{{ t ".fallback_only" }}</p><div id="flash">{{ notice }}</div><input name="authenticity_token" value="{{ csrf_token }}">"#,
    ).unwrap();

    let app_src = r##"
application "trax_fullstack", version: "0.1.0" do
  set :rust, :none
  set :views, "app/views"
  set :locales, "config/locales"
  default_locale :en
  set :format_extensions, true
  set :max_upload_bytes, 1048576

  setting :secret_key, env: "SECRET_KEY_BASE", secret: true
  cookies secret: :secret_key
  session cookie: :_trax_session, encrypted: true, http_only: true, same_site: :lax
  flash cookie: :_trax_flash

  use_layer :fetch_metadata
  use_layer :csrf
  use_layer :method_override

  params :UploadParams do
    field :file, :upload, in: :multipart
    field :caption, :string, in: :form, optional: true
  end

  controller "Notes" do
    before_action :require_auth, only: [:create, :update, :destroy]

    def index
      user = session[:user] || "guest"
      notice = flash[:notice] || ""
      render "notes/index", locals: { user: user, notice: notice }
    end

    def create
      redirect_to notes_path, status: :see_other, notice: "Note saved!"
    end

    def show
      respond_to do |f|
        f.html { render plain: "html-note-#{params[:id]}" }
        f.json { render json: { id: params[:id], fmt: request_format } }
        f.text { render plain: "text-note-#{params[:id]}" }
      end
    end

    def update
      render json: { updated: params[:id], title: params[:title] || "" }
    end

    def destroy
      head :no_content
    end

    private
    def require_auth
      return head(:unauthorized) unless session[:user]
    end
  end

  controller "Admin::Dashboards" do
    def index
      return head(:unauthorized) unless session[:user]
      render json: { admin: session[:user] }
    end
  end

  resources :notes, only: [:index, :create, :show, :update, :destroy]

  namespace :admin do
    resources :dashboards, only: [:index]
  end

  post "/login" do
    session[:user] = params[:user] || "alice"
    set_cookie :prefs, "dark", signed: true
    set_cookie :vault, "secret42", encrypted: true
    render json: { logged_in: true }
  end

  get "/whoami" do
    render json: {
      user: session[:user],
      prefs: cookie(:prefs),
      vault: encrypted_cookie(:vault),
    }
  end

  post "/logout" do
    reset_session
    delete_cookie :prefs
    head :no_content
  end

  post "/upload", params: :UploadParams do
    u = request_upload(:file)
    if u.nil?
      render json: { error: "missing file" }, status: :bad_request
    else
      render json: {
        filename: u.filename,
        content_type: u.content_type,
        byte_size: u.byte_size,
        text: u.bytes,
        caption: params[:caption] || "",
      }
    end
  end
end
"##;
    let app_path = dir.join("config/application.rbst");
    std::fs::write(&app_path, app_src).unwrap();
    let ir = compile(app_path.to_str().unwrap(), app_src).unwrap();
    let mut files = emit_files(&ir);

    assert!(files.contains_key("src/web_runtime.rs"));
    assert!(files["Cargo.toml"].contains("ring ="));
    assert!(files["Cargo.toml"].contains("base64 ="));
    assert!(files["Cargo.toml"].contains("bytes ="));
    assert!(files["Cargo.toml"].contains("tower ="));
    assert!(files["src/main.rs"].contains("layers::init_csrf_key()"));
    assert!(files["src/main.rs"].contains("web_runtime::init_web_keys()"));
    assert!(files["src/main.rs"].contains("layers::apply_outer_layers(app)"));
    assert!(files.contains_key("Cargo.lock"));

    // Append live in-process HTTP E2E tests into emitted src/main.rs
    files.get_mut("src/main.rs").unwrap().push_str(E2E_MAIN_TESTS);

    let out_dir = dir.join("out");
    for (rel, content) in &files {
        let full = out_dir.join(rel);
        if let Some(p) = full.parent() { std::fs::create_dir_all(p).unwrap(); }
        std::fs::write(full, content).unwrap();
    }

    let target_dir = std::env::var_os("CARGO_TARGET_DIR")
        .map(|d| PathBuf::from(d).join("axum_emitted_web_e2e"))
        .unwrap_or_else(|| std::env::temp_dir().join("r2r_axum_emitted_web_e2e"));
    let test_out = Command::new("cargo")
        .args(["test", "--locked", "--offline", "--manifest-path"])
        .arg(out_dir.join("Cargo.toml"))
        .arg("--target-dir")
        .arg(&target_dir)
        .env("RUSTFLAGS", "-Dwarnings")
        .output()
        .expect("cargo test should run");
    assert!(
        test_out.status.success(),
        "Full-stack emitted crate failed RUSTFLAGS=-Dwarnings cargo test --locked --offline:
STDOUT:
{}
STDERR:
{}",
        String::from_utf8_lossy(&test_out.stdout),
        String::from_utf8_lossy(&test_out.stderr),
    );
    let _ = std::fs::remove_dir_all(&dir);
}

const E2E_MAIN_TESTS: &str = r##"
#[cfg(test)]
mod http_e2e {
    use super::*;
    use axum::http::{Request, StatusCode};
    use tower::ServiceExt as _;

    fn init_keys() {
        let secret = b"0123456789abcdef0123456789abcdef0123456789abcdef";
        layers::init_csrf_key_from_bytes(secret).unwrap();
        web_runtime::init_web_keys_from_bytes(secret).unwrap();
    }

    fn build_app() -> layers::MethodOverrideService<axum::Router> {
        layers::apply_outer_layers(layers::apply_layers(routes::router()))
    }

    fn extract_set_cookie(res: &axum::response::Response, name: &str) -> Option<String> {
        for hv in res.headers().get_all(axum::http::header::SET_COOKIE) {
            let s = hv.to_str().ok()?;
            if let Some(rest) = s.strip_prefix(&format!("{name}=")) {
                let val = rest.split(';').next().unwrap_or("");
                return Some(val.to_string());
            }
        }
        None
    }

    fn has_delete_cookie(res: &axum::response::Response, name: &str) -> bool {
        res.headers().get_all(axum::http::header::SET_COOKIE).iter().any(|hv| {
            hv.to_str().map(|s| s.starts_with(&format!("{name}=")) && s.contains("Max-Age=0")).unwrap_or(false)
        })
    }

    async fn body_text(res: axum::response::Response) -> String {
        let bytes = axum::body::to_bytes(res.into_body(), 1024 * 1024).await.unwrap();
        String::from_utf8(bytes.to_vec()).unwrap()
    }

    #[tokio::test]
    async fn end_to_end_fullstack_web_primitives() {
        init_keys();

        // 1. Typed path helpers
        assert_eq!(routes::notes_path(), "/notes");
        assert_eq!(routes::note_path(42), "/notes/42");
        assert_eq!(routes::admin_dashboards_path(), "/admin/dashboards");

        // 2. GET /notes -> EN locale, CSRF cookie + embedded {{ csrf_token }}
        let res = build_app().oneshot(Request::builder().uri("/notes").body(axum::body::Body::empty()).unwrap()).await.unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let csrf_cookie = extract_set_cookie(&res, "_trax_csrf").expect("csrf cookie set");
        let html = body_text(res).await;
        assert!(html.contains("<h1>Notes Board</h1>"), "html={html}");
        assert!(html.contains("Hello, guest!"), "html={html}");
        assert!(html.contains("English Fallback"), "html={html}");
        let csrf_tok = csrf_cookie.split('.').next().unwrap().to_string();
        assert!(html.contains(&format!("value=\"{csrf_tok}\"")), "csrf token missing from HTML: {html}");

        // 3. Locale via ?locale=es and Accept-Language: es (plus EN fallback)
        let res_es = build_app().oneshot(Request::builder().uri("/notes?locale=es").body(axum::body::Body::empty()).unwrap()).await.unwrap();
        let html_es = body_text(res_es).await;
        assert!(html_es.contains("<h1>Tablero de Notas</h1>"), "html_es={html_es}");
        assert!(html_es.contains("Hola, guest!"), "html_es={html_es}");
        assert!(html_es.contains("English Fallback"), "missing-in-es should fall back to EN");

        let res_al = build_app().oneshot(Request::builder().uri("/notes").header("accept-language", "es-MX,es;q=0.9,en;q=0.5").body(axum::body::Body::empty()).unwrap()).await.unwrap();
        let html_al = body_text(res_al).await;
        assert!(html_al.contains("<h1>Tablero de Notas</h1>"), "html_al={html_al}");

        // 4. Fetch Metadata blocks cross-site POST -> 403
        let res_fm = build_app().oneshot(
            Request::builder().method("POST").uri("/login")
                .header("sec-fetch-site", "cross-site")
                .header("cookie", format!("_trax_csrf={csrf_cookie}"))
                .header("x-csrf-token", &csrf_tok)
                .body(axum::body::Body::empty()).unwrap()
        ).await.unwrap();
        assert_eq!(res_fm.status(), StatusCode::FORBIDDEN);

        // 5. Missing or tampered CSRF -> 403
        let res_nocsrf = build_app().oneshot(
            Request::builder().method("POST").uri("/login").body(axum::body::Body::empty()).unwrap()
        ).await.unwrap();
        assert_eq!(res_nocsrf.status(), StatusCode::FORBIDDEN);

        let res_badcsrf = build_app().oneshot(
            Request::builder().method("POST").uri("/login")
                .header("cookie", format!("_trax_csrf={csrf_cookie}"))
                .header("x-csrf-token", "tampered-token")
                .body(axum::body::Body::empty()).unwrap()
        ).await.unwrap();
        assert_eq!(res_badcsrf.status(), StatusCode::FORBIDDEN);

        // 6. Unauthenticated POST /notes hits before_action :require_auth -> 401
        let res_unauth = build_app().oneshot(
            Request::builder().method("POST").uri("/notes")
                .header("cookie", format!("_trax_csrf={csrf_cookie}"))
                .header("x-csrf-token", &csrf_tok)
                .body(axum::body::Body::empty()).unwrap()
        ).await.unwrap();
        assert_eq!(res_unauth.status(), StatusCode::UNAUTHORIZED);

        // 7. POST /login sets encrypted session + signed prefs + encrypted vault cookies
        let res_login = build_app().oneshot(
            Request::builder().method("POST").uri("/login")
                .header("sec-fetch-site", "same-origin")
                .header("content-type", "application/x-www-form-urlencoded")
                .header("cookie", format!("_trax_csrf={csrf_cookie}"))
                .header("x-csrf-token", &csrf_tok)
                .body(axum::body::Body::from("user=ada")).unwrap()
        ).await.unwrap();
        assert_eq!(res_login.status(), StatusCode::OK);
        let sess_cookie = extract_set_cookie(&res_login, "_trax_session").expect("session cookie");
        let prefs_cookie = extract_set_cookie(&res_login, "prefs").expect("prefs cookie");
        let vault_cookie = extract_set_cookie(&res_login, "vault").expect("vault cookie");
        assert!(!sess_cookie.contains("ada"), "session must be AES-256-GCM encrypted");
        assert!(!vault_cookie.contains("secret42"), "encrypted cookie must not expose plaintext");

        // 8. Signed & encrypted cookie roundtrip + tamper & cross-name rejection
        let auth_cookies = format!("_trax_csrf={csrf_cookie}; _trax_session={sess_cookie}; prefs={prefs_cookie}; vault={vault_cookie}");
        let res_who = build_app().oneshot(
            Request::builder().uri("/whoami").header("cookie", &auth_cookies).body(axum::body::Body::empty()).unwrap()
        ).await.unwrap();
        assert_eq!(res_who.status(), StatusCode::OK);
        let who: serde_json::Value = serde_json::from_str(&body_text(res_who).await).unwrap();
        assert_eq!(who["user"], "ada");
        assert_eq!(who["prefs"], "dark");
        assert_eq!(who["vault"], "secret42");
        assert!(web_runtime::verify_signed_cookie("other_name", &prefs_cookie).is_none());
        assert!(web_runtime::decrypt_cookie_value("other_name", &vault_cookie).is_none());
        let mut bad_sess = sess_cookie.clone();
        bad_sess.replace_range(0..1, if bad_sess.starts_with('A') { "B" } else { "A" });
        let res_tamper = build_app().oneshot(
            Request::builder().uri("/admin/dashboards")
                .header("cookie", format!("_trax_session={bad_sess}"))
                .body(axum::body::Body::empty()).unwrap()
        ).await.unwrap();
        assert_eq!(res_tamper.status(), StatusCode::UNAUTHORIZED);

        // 9. Authenticated POST /notes -> 303 redirect + sets flash cookie; GET /notes reads & clears flash
        let res_create = build_app().oneshot(
            Request::builder().method("POST").uri("/notes")
                .header("cookie", &auth_cookies)
                .header("x-csrf-token", &csrf_tok)
                .body(axum::body::Body::empty()).unwrap()
        ).await.unwrap();
        assert_eq!(res_create.status(), StatusCode::SEE_OTHER);
        assert_eq!(res_create.headers().get(axum::http::header::LOCATION).unwrap(), "/notes");
        let flash_cookie = extract_set_cookie(&res_create, "_trax_flash").expect("flash cookie");

        let res_flash = build_app().oneshot(
            Request::builder().uri("/notes")
                .header("cookie", format!("{auth_cookies}; _trax_flash={flash_cookie}"))
                .body(axum::body::Body::empty()).unwrap()
        ).await.unwrap();
        assert_eq!(res_flash.status(), StatusCode::OK);
        assert!(has_delete_cookie(&res_flash, "_trax_flash"), "flash must clear with Max-Age=0 after read");
        let html_flash = body_text(res_flash).await;
        assert!(html_flash.contains("Hello, ada!"));
        assert!(html_flash.contains("<div id=\"flash\">Note saved!</div>"));

        // 10. Outer MethodOverrideService: POST /notes/42 with _method=patch & _method=delete
        let res_patch = build_app().oneshot(
            Request::builder().method("POST").uri("/notes/42")
                .header("content-type", "application/x-www-form-urlencoded")
                .header("cookie", &auth_cookies)
                .body(axum::body::Body::from(format!("_method=patch&authenticity_token={csrf_tok}&title=Updated"))).unwrap()
        ).await.unwrap();
        assert_eq!(res_patch.status(), StatusCode::OK);
        let patched: serde_json::Value = serde_json::from_str(&body_text(res_patch).await).unwrap();
        assert_eq!(patched["updated"], "42");
        assert_eq!(patched["title"], "Updated");

        let res_del = build_app().oneshot(
            Request::builder().method("POST").uri("/notes/42")
                .header("content-type", "application/x-www-form-urlencoded")
                .header("cookie", &auth_cookies)
                .body(axum::body::Body::from(format!("_method=delete&authenticity_token={csrf_tok}"))).unwrap()
        ).await.unwrap();
        assert_eq!(res_del.status(), StatusCode::NO_CONTENT);

        // 11. Format negotiation (.json extension vs Accept header vs default HTML)
        let res_jext = build_app().oneshot(Request::builder().uri("/notes/42.json").body(axum::body::Body::empty()).unwrap()).await.unwrap();
        assert_eq!(res_jext.status(), StatusCode::OK);
        let j1: serde_json::Value = serde_json::from_str(&body_text(res_jext).await).unwrap();
        assert_eq!(j1["id"], "42");
        assert_eq!(j1["fmt"], "json");

        let res_jacc = build_app().oneshot(Request::builder().uri("/notes/42").header("accept", "application/json").body(axum::body::Body::empty()).unwrap()).await.unwrap();
        let j2: serde_json::Value = serde_json::from_str(&body_text(res_jacc).await).unwrap();
        assert_eq!(j2["id"], "42");
        assert_eq!(j2["fmt"], "json");

        let res_html = build_app().oneshot(Request::builder().uri("/notes/42").body(axum::body::Body::empty()).unwrap()).await.unwrap();
        assert_eq!(body_text(res_html).await, "html-note-42");

        // 12. Multipart file upload with CSRF field + zero-copy bytes::Bytes verification
        let boundary = "----TraxBound77";
        let mp_body = format!(
            "--{boundary}\r\nContent-Disposition: form-data; name=\"authenticity_token\"\r\n\r\n{csrf_tok}\r\n--{boundary}\r\nContent-Disposition: form-data; name=\"caption\"\r\n\r\nhello-pic\r\n--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"note.txt\"\r\nContent-Type: text/plain\r\n\r\nzero-copy-payload\r\n--{boundary}--\r\n"
        );
        let raw_bytes = bytes::Bytes::from(mp_body.clone());
        let parsed_mp = web_runtime::parse_multipart(&format!("multipart/form-data; boundary={boundary}"), raw_bytes.clone(), 4096).unwrap();
        let up = parsed_mp.files.get("file").unwrap();
        let base_ptr = raw_bytes.as_ptr() as usize;
        let slice_ptr = up.bytes.as_ptr() as usize;
        assert!(slice_ptr >= base_ptr && slice_ptr + up.bytes.len() <= base_ptr + raw_bytes.len(), "UploadedFile bytes must be a zero-copy slice of request Bytes");

        let res_up = build_app().oneshot(
            Request::builder().method("POST").uri("/upload")
                .header("content-type", format!("multipart/form-data; boundary={boundary}"))
                .header("cookie", &auth_cookies)
                .body(axum::body::Body::from(mp_body)).unwrap()
        ).await.unwrap();
        assert_eq!(res_up.status(), StatusCode::OK);
        let up_json: serde_json::Value = serde_json::from_str(&body_text(res_up).await).unwrap();
        assert_eq!(up_json["filename"], "note.txt");
        assert_eq!(up_json["content_type"], "text/plain");
        assert_eq!(up_json["byte_size"], 17);
        assert_eq!(up_json["text"], "zero-copy-payload");
        assert_eq!(up_json["caption"], "hello-pic");

        // 13. POST /logout resets session & deletes cookie
        let res_out = build_app().oneshot(
            Request::builder().method("POST").uri("/logout")
                .header("cookie", &auth_cookies)
                .header("x-csrf-token", &csrf_tok)
                .body(axum::body::Body::empty()).unwrap()
        ).await.unwrap();
        assert_eq!(res_out.status(), StatusCode::NO_CONTENT);
        assert!(has_delete_cookie(&res_out, "_trax_session"));
        assert!(has_delete_cookie(&res_out, "prefs"));
    }
}
"##;
