//! ActionView integration bridge for SQL/model view locals, validation errors, and fragment caching.

use crate::emit::body_http;
use crate::emit::body_sql_expr::SqlLowerCtx;
use crate::ir::AxumIr;
use crate::ir_t6::CacheBackend;
use r2r_core::types::ScalarType;
use r2r_sql::{model_table, rust_field_ident, table_to_record_fields};
use r2r_tower::axum_layers_has_csrf;
use std::collections::BTreeSet;

/// Returns `true` when SQL HTML renders must inject system view locals (`__locale` or `__csrf_token`).
pub(crate) fn sql_view_needs_system_locals(ir: &AxumIr) -> bool {
    ir.html.has_locales() || (ir.html.uses_csrf_token() && axum_layers_has_csrf(&ir.layers))
}

/// Append both human-readable and JSON `SliceLocals` entries for a `ValidationErrors` expression.
pub(crate) fn push_validation_errors_entries(
    k: &str,
    expr_code: &str,
    pre: &mut Vec<String>,
    entries: &mut Vec<(String, String)>,
) {
    let idx = pre.len();
    pre.push(format!("let __ve_{idx} = &({expr_code});"));
    pre.push(format!("let __ve_s_{idx} = __ve_{idx}.to_string();"));
    pre.push(format!("let __ve_j_{idx} = __ve_{idx}.to_json();"));
    entries.push((k.to_string(), format!("__ve_s_{idx}.as_str()")));
    entries.push((format!("{k}.__json"), format!("__ve_j_{idx}.as_str()")));
    entries.push(("__errors_json".to_string(), format!("__ve_j_{idx}.as_str()")));
}

/// Append dotted `<k>.<column>` `SliceLocals` entries for a `ModelRow` or `TrackedModelRow`.
pub(crate) fn push_model_row_dotted_slice_entries(
    ctx: &SqlLowerCtx<'_>,
    k: &str,
    expr_code: &str,
    model_name: &str,
    tracked: bool,
    pre: &mut Vec<String>,
    entries: &mut Vec<(String, String)>,
) -> bool {
    let Some(model) = ctx.ir.sql.models.iter().find(|m| m.name == model_name) else {
        return false;
    };
    let Some(table) = model_table(model, ctx.ir.sql.schema.as_ref()) else {
        return false;
    };
    let fields = table_to_record_fields(table);
    let v = format!("__mr_{}", pre.len());
    if tracked {
        pre.push(format!("let {v} = &({expr_code}).record;"));
    } else {
        pre.push(format!("let {v} = &({expr_code});"));
    }
    for f in &fields {
        let fid = rust_field_ident(&f.name);
        let fexpr = format!("{v}.{fid}");
        let dk = format!("{k}.{}", f.name);
        match (f.optional, f.ty) {
            (false, ScalarType::Bool) => entries.push((dk, format!("if {fexpr} {{ \"true\" }} else {{ \"false\" }}"))),
            (true, ScalarType::Bool) => entries.push((dk, format!("match {fexpr} {{ Some(true) => \"true\", Some(false) => \"false\", None => \"\" }}"))),
            (false, ScalarType::String) => entries.push((dk, format!("{fexpr}.as_str()"))),
            (true, ScalarType::String) => entries.push((dk, format!("{fexpr}.as_deref().unwrap_or(\"\")"))),
            (opt, ScalarType::I64) => body_http::push_itoa_slice_entry(dk, &fexpr, opt, false, pre, entries),
            (opt, ScalarType::I32) => body_http::push_itoa_slice_entry(dk, &fexpr, opt, true, pre, entries),
            (false, ScalarType::F64) => {
                let lv = format!("__lv_{}", pre.len());
                pre.push(format!("let {lv} = {fexpr}.to_string();"));
                entries.push((dk, format!("{lv}.as_str()")));
            }
            (true, ScalarType::F64) => {
                let lv = format!("__lv_{}", pre.len());
                pre.push(format!("let {lv} = {fexpr}.as_ref().map(|x| x.to_string());"));
                entries.push((dk, format!("{lv}.as_deref().unwrap_or(\"\")")));
            }
        }
    }
    true
}

/// Wire `crate::views::set_fragment_cache_hooks` to synchronous `SokuryuCache` backends at startup.
pub(crate) fn emit_fragment_cache_startup(out: &mut String, ir: &AxumIr) {
    if !ir.has_views() || !r2r_html::ir_uses_fragment_cache(&ir.html) {
        return;
    }
    let sync_cache = ir.t6.cache.as_ref().is_some_and(|c| {
        matches!(c.backend, CacheBackend::Memory | CacheBackend::Sqlite)
    });
    if !sync_cache {
        return;
    }
    out.push_str(
        "    crate::views::set_fragment_cache_hooks(\n\
         \x20       |k| crate::cache::global().read_raw(k),\n\
         \x20       |k, v, ttl| { let _ = crate::cache::global().write_raw(k, v.to_string(), ttl); },\n\
         \x20   );\n",
    );
}

/// Inject `__locale` and `__csrf_token` system locals into SQL view renders when enabled.
pub(crate) fn push_sql_view_system_locals(
    ctx: &mut SqlLowerCtx<'_>,
    explicit_keys: &BTreeSet<String>,
    pre: &mut Vec<String>,
    entries: &mut Vec<(String, String)>,
) {
    if ctx.ir.html.has_locales() && !explicit_keys.contains("__locale") {
        let idx = pre.len();
        ctx.uses_headers = true;
        pre.push(format!(
            "let __req_loc_{idx}: crate::views::Locale = crate::web_runtime::query_param_value(uri.query(), \"locale\").as_deref().and_then(crate::views::Locale::from_str_opt).unwrap_or_else(|| headers.get(axum::http::header::ACCEPT_LANGUAGE).and_then(|v| v.to_str().ok()).map(crate::views::Locale::from_accept_language).unwrap_or(crate::views::Locale::DEFAULT));"
        ));
        entries.push(("__locale".to_string(), format!("__req_loc_{idx}.as_str()")));
    }
    if ctx.ir.html.uses_csrf_token()
        && axum_layers_has_csrf(&ctx.ir.layers)
        && !explicit_keys.contains("__csrf_token")
    {
        entries.push((
            "__csrf_token".to_string(),
            "csrf_ext.as_ref().map(|axum::Extension(t)| t.0.as_str()).unwrap_or(\"\")".to_string(),
        ));
    }
}

#[cfg(test)]
mod tests {
    use crate::{compile, emit};
    use std::path::{Path, PathBuf};
    use std::process::Command;

    fn write_file(root: &Path, rel: &str, body: &str) {
        let full = root.join(rel);
        if let Some(p) = full.parent() {
            std::fs::create_dir_all(p).unwrap();
        }
        std::fs::write(full, body).unwrap();
    }

    fn shared_target_dir() -> PathBuf {
        std::env::var_os("CARGO_TARGET_DIR")
            .map(|d| {
                let p = PathBuf::from(d);
                let abs = if p.is_absolute() {
                    p
                } else {
                    std::env::current_dir().map(|cwd| cwd.join(&p)).unwrap_or(p)
                };
                abs.join("axum_emitted_shared")
            })
            .unwrap_or_else(|| std::env::temp_dir().join("r2r_axum_emitted_shared"))
    }

    #[test]
    fn r3a_view_bridge_live_http_e2e_locked_offline() {
        let pid = std::process::id();
        let app = std::env::temp_dir().join(format!("r2r_r3a_vb_app_{pid}"));
        let _ = std::fs::remove_dir_all(&app);
        std::fs::create_dir_all(&app).unwrap();
        write_file(&app, "config/locales/en.yml", "en:\n  items:\n    zero: \"No items\"\n    one: \"%{count} item\"\n    other: \"%{count} items\"\n");
        write_file(&app, "config/locales/fr.yml", "fr:\n  items:\n    one: \"%{count} article\"\n    other: \"%{count} articles\"\n");
        write_file(&app, "config/locales/ru.yml", "ru:\n  items:\n    one: \"%{count} элемент\"\n    few: \"%{count} элемента\"\n    many: \"%{count} элементов\"\n    other: \"%{count} элемента\"\n");
        write_file(&app, "app/views/posts_form.html", concat!(
            r#"{% form_with model: post, url: "/posts", method: :post do |f| %}"#, 
            r#"{{ f.label :title }}{{ f.text_field :title }}{{ f.errors :title }}"#, 
            r#"{{ f.text_area :body }}{{ f.errors :body }}"#, 
            r#"{{ f.check_box :published }}{{ f.submit "Publish" }}{% endform_with %}"#, 
            r#"<p class="err-summary">{{ errors }}</p>"#, 
            r#"<p class="meta">{{ number_to_currency(price) }}|{{ pluralize(views_count, "view") }}|{{ dom_id(post) }}</p>"#, 
            r#"{% turbo_frame_tag dom_id(post, prefix: "edit") %}Frame{% endturbo_frame_tag %}"#, 
        ));
        write_file(&app, "app/views/cached_box.html", concat!(
            r#"{% cache cache_key, expires_in: 60 %}<span class="frag">{{ payload }}</span>{% endcache %}"#, 
            r#"{% cache "plain_hero", skip_digest: true %}<b>{{ payload }}</b>{% endcache %}"#, 
        ));
        write_file(&app, "app/views/i18n_box.html", r#"{{ t "items", count: count }}|{{ l day, format: :short }}"#);
        let app_src = r##"application "r3a_vb_e2e", version: "0.1.0" do
  set :rust, :none
  database :sqlite, path: ":memory:"
  cache :memory
  create_table :posts do |t|
    t.string :title, null: false
    t.text :body, null: false
    t.boolean :published, null: false
    t.integer :views_count, null: false
    t.float :rating
    t.date :published_on, null: false
    t.timestamps
  end
  model :Post, table: :posts do
    validates :title, presence: true
    validates :body, length: { minimum: 5 }
  end
  params :PostForm do
    field :title, :string, in: :form
    field :body, :string, in: :form
    field :published, :bool, in: :form
  end
  params :IdParam do
    field :id, :i64, in: :path
  end
  params :CacheQuery do
    field :key, :string, in: :query
    field :v, :string, in: :query
  end
  params :I18nQuery do
    field :count, :i64, in: :query
  end
  post "/posts", params: :PostForm do
    post = Post.new(id: 0, title: params[:title], body: params[:body], published: params[:published], views_count: 5, rating: nil, published_on: "2026-12-18", created_at: "2026-12-18", updated_at: "2026-12-18")
    if post.invalid?
      return render :posts_form, status: 422, locals: { post: post, errors: post.errors, price: "12.5", views_count: 5 }
    end
    new_id = Post.insert!(title: params[:title], body: params[:body], published: params[:published], views_count: 5, rating: nil, published_on: "2026-12-18", created_at: "2026-12-18", updated_at: "2026-12-18", returning: :id)
    saved = Post.find(new_id)
    if saved.nil?
      return head :not_found
    end
    render :posts_form, status: 200, locals: { post: saved, errors: "", price: "12.5", views_count: 5 }
  end
  get "/posts/:id/tracked", params: :IdParam do
    row = Post.find(params[:id])
    if row.nil?
      return head :not_found
    end
    tracked = row.track
    render :posts_form, status: 200, locals: { post: tracked, errors: "", price: "99.95", views_count: 1 }
  end
  get "/cached", params: :CacheQuery do
    render :cached_box, status: 200, locals: { cache_key: params[:key], payload: params[:v] }
  end
  get "/i18n", params: :I18nQuery do
    render :i18n_box, status: 200, locals: { count: params[:count], day: "2026-12-18" }
  end
end
"##;
        let cfg = app.join("config/application.rbst");
        write_file(&app, "config/application.rbst", app_src);
        let ir = compile(cfg.to_str().unwrap(), app_src).expect("compile view bridge e2e");
        let mut files = emit::files(&ir);
        files.get_mut("src/main.rs").unwrap().push_str(LIVE_ORACLE);
        let out_dir = std::env::temp_dir().join(format!("r2r_r3a_vb_out_{pid}"));
        let _ = std::fs::remove_dir_all(&out_dir);
        for (rel, content) in &files {
            write_file(&out_dir, rel, content);
        }
        let _ = std::fs::remove_dir_all(&app);
        let target_dir = shared_target_dir();
        let manifest = out_dir.join("Cargo.toml");
        let run = |offline: bool| {
            let mut cmd = Command::new("cargo");
            cmd.current_dir(&out_dir).arg("test").arg("--locked");
            if offline {
                cmd.arg("--offline");
            }
            cmd.arg("--manifest-path")
                .arg(&manifest)
                .arg("--target-dir")
                .arg(&target_dir)
                .env("RUSTFLAGS", "-Dwarnings")
                .output()
                .expect("spawn cargo")
        };
        let mut out = run(true);
        if !out.status.success() {
            let stderr = String::from_utf8_lossy(&out.stderr);
            if ["--offline", "no matching package named", "attempting to make an HTTP request", "failed to select a version", "cannot access the network"]
                .iter()
                .any(|p| stderr.contains(p))
            {
                out = run(false);
            }
        }
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        if out.status.success() {
            let _ = std::fs::remove_dir_all(&out_dir);
        }
        assert!(out.status.success(), "view_bridge live oracle failed:\nSTDOUT:\n{stdout}\nSTDERR:\n{stderr}");
    }

    const LIVE_ORACLE: &str = r##"
#[cfg(test)]
mod r3a_vb_live {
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
    fn get(addr: std::net::SocketAddr, path: &str, hdr: &str) -> (u16, String, String) {
        raw_req(addr, &format!("GET {path} HTTP/1.1\r\nHost: localhost\r\n{hdr}Connection: close\r\n\r\n"))
    }
    fn post_form(addr: std::net::SocketAddr, path: &str, form: &str) -> (u16, String, String) {
        raw_req(addr, &format!("POST {path} HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{form}", form.len()))
    }
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn full_actionview_roundtrip() {
        let mut db = db::open_db().await.unwrap();
        db::run_migrations(&mut db).await.unwrap();
        db::prepare_all_queries(&mut db).await.unwrap();
        cache::init_cache(cache::SokuryuCache::new(cache::CACHE_DEFAULT_TTL_SECS, cache::CACHE_MAX_ENTRIES));
        views::set_fragment_cache_hooks(|k| cache::global().read_raw(k), |k, v, ttl| { let _ = cache::global().write_raw(k, v.to_string(), ttl); });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let app = routes::router(std::sync::Arc::new(db));
        tokio::spawn(async move { let _ = axum::serve(listener, app).await; });

        let (st, head, body) = post_form(addr, "/posts", "title=&body=hi&published=true");
        assert_eq!(st, 422, "body={body}");
        assert!(head.contains("content-type: text/html"));
        assert!(body.contains(r#"<div class="field_with_errors">"#), "body={body}");
        assert!(body.contains(r#"aria-invalid="true""#), "body={body}");
        assert!(body.contains(r#"<span class="field-error">can&#x27;t be blank</span>"#), "body={body}");
        assert!(body.contains(">hi</textarea>"), "body={body}");
        assert!(body.contains(r#"checked="checked""#), "body={body}");
        assert!(body.contains("<p class=\"err-summary\">") && body.contains("Title"), "body={body}");

        let (st, _, body) = post_form(addr, "/posts", "title=Hello+ActionView&body=Body+content+here&published=true");
        assert_eq!(st, 200, "body={body}");
        assert!(!body.contains("field_with_errors"));
        assert!(!body.contains("aria-invalid"));
        assert!(body.contains(r#"value="Hello ActionView""#), "body={body}");
        assert!(body.contains(r#"<turbo-frame id="edit_post_1">Frame</turbo-frame>"#), "body={body}");
        assert!(body.contains("$12.50|5 views|post_1"), "body={body}");

        let (st, _, body) = get(addr, "/posts/1/tracked", "");
        assert_eq!(st, 200, "tracked={body}");
        assert!(body.contains(r#"value="Hello ActionView""#), "tracked={body}");
        assert!(body.contains("$99.95|1 view|post_1"), "tracked={body}");

        let (st, _, c1) = get(addr, "/cached?key=hero&v=first", "");
        assert_eq!(st, 200);
        assert_eq!(c1, "<span class=\"frag\">first</span><b>first</b>");
        assert_eq!(cache::global().read_raw("plain_hero").as_deref(), Some("<b>first</b>"));
        let (st, _, c2) = get(addr, "/cached?key=hero&v=second", "");
        assert_eq!(st, 200);
        assert_eq!(c2, "<span class=\"frag\">first</span><b>first</b>");
        assert!(cache::global().delete("plain_hero"));
        let (st, _, c3) = get(addr, "/cached?key=hero&v=second", "");
        assert_eq!(st, 200);
        assert_eq!(c3, "<span class=\"frag\">first</span><b>second</b>");

        let (st, _, en0) = get(addr, "/i18n?count=0", "");
        assert_eq!(st, 200);
        assert_eq!(en0, "No items|Dec 18");
        let (st, _, ru2) = get(addr, "/i18n?count=2&locale=ru", "");
        assert_eq!(st, 200);
        assert!(ru2.starts_with("2 элемента|"), "ru2={ru2}");
        let (st, _, ru5) = get(addr, "/i18n?count=5&locale=ru", "");
        assert_eq!(st, 200);
        assert!(ru5.starts_with("5 элементов|"), "ru5={ru5}");
        let (st, _, fr1) = get(addr, "/i18n?count=1", "Accept-Language: fr-FR,fr;q=0.9\r\n");
        assert_eq!(st, 200);
        assert!(fr1.starts_with("1 article|"), "fr1={fr1}");
    }
}
"##;
}
