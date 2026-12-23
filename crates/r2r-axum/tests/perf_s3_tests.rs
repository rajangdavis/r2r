use crate::common;
use r2r_axum::{compile, emit_files};
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

fn make_temp_dir(label: &str) -> PathBuf {
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let n = SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("r2r_axum_perf_s3_{label}_{}_{}", std::process::id(), n));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn routes_uses_put_u8_and_fmt_i64_stack_matches_oracle() {
    let app = r##"
application "perf_s3_routes_oracle" do
  set :rust, :none
  database :sqlite, path: "perf_s3.sqlite3"
  view :home, locals: [:count], template: "<p>{{ count }}</p>"
  get "/" do
    count = 42
    render :home, count: count
  end
end
"##;
    let ir = compile("config/application.rbst", app).expect("app must compile");
    let files = emit_files(&ir);
    let routes = &files["src/routes.rs"];
    assert!(routes.contains("impl crate::db::ByteSink for bytes::BytesMut"), "expected ByteSink impl");
    assert!(routes.contains("impl crate::views::HtmlByteSink for bytes::BytesMut"), "expected HtmlByteSink impl");
    assert_eq!(routes.matches("bytes::BufMut::put_u8(self, byte);").count(), 2, "both push_byte must use put_u8");
    assert!(!routes.contains("self.extend_from_slice(&[byte]);"), "push_byte must not call extend_from_slice");
    let lut_start = routes.find("const DEC_DIGITS_LUT: &[u8; 200]").expect("DEC_DIGITS_LUT must be emitted");
    let fn_end = routes[lut_start..].find("struct HtmlStackBuf").expect("struct HtmlStackBuf must follow");
    let fmt_fn = &routes[lut_start..lut_start + fn_end];

    let tmp = make_temp_dir("fmt_i64");
    let test_rs = tmp.join("fmt_oracle.rs");
    let test_bin = tmp.join("fmt_oracle_bin");
    let harness = format!(
        r##"{fmt_fn}
#[test]
fn fmt_i64_stack_exhaustive_edge_cases() {{
    let cases = [
        i64::MIN, i64::MIN + 1, -1_000_000_007, -100, -99, -10, -9, -1,
        0, 1, 9, 10, 99, 100, 999_999, i64::MAX - 1, i64::MAX,
    ];
    for v in cases {{
        let mut buf = [0u8; 24];
        assert_eq!(fmt_i64_stack(v, &mut buf), v.to_string(), "mismatch for {{v}}");
    }}
}}
"##
    );
    std::fs::write(&test_rs, harness).unwrap();
    let build = Command::new("rustc")
        .args(["--edition", "2021", "--test", "-D", "warnings"])
        .arg(&test_rs)
        .arg("-o")
        .arg(&test_bin)
        .output()
        .expect("rustc must run");
    assert!(build.status.success(), "fmt_i64_stack rustc failed:\n{}", String::from_utf8_lossy(&build.stderr));
    let run = Command::new(&test_bin).output().expect("fmt_i64_stack oracle must run");
    let _ = std::fs::remove_dir_all(&tmp);
    assert!(run.status.success(), "fmt_i64_stack oracle failed:\n{}", String::from_utf8_lossy(&run.stdout));
}

#[test]
fn response_cache_zero_alloc_clears_cookie_and_borrows_inm_on_hit() {
    let app = r##"
application "perf_s3_cache_oracle" do
  set :rust, :none
  database :sqlite, path: "perf_s3_cache.sqlite3"
  view :home, template: "<p>hello-s3</p>"
  get "/", cache: :private do
    render :home
  end
  law :cached_and_etag do
    r1 = respond(:get, "/")
    assert_eq r1.status, 200
    assert_eq r1.header("x-r2r-cache"), "miss"
    assert r1.body.include?("hello-s3")
    r2 = respond(:get, "/")
    assert_eq r2.status, 200
    assert_eq r2.header("x-r2r-cache"), "hit"
    assert r2.body.include?("hello-s3")
  end
end
"##;
    let ir = compile("config/application.rbst", app).expect("cache app must compile");
    let files = emit_files(&ir);
    let rc = &files["src/response_cache.rs"];
    let store_idx = rc.find("async fn store_response").expect("store_response missing");
    let mw_idx = rc.find("pub async fn cache_middleware").expect("cache_middleware missing");
    let store_fn = &rc[store_idx..mw_idx];
    assert!(!store_fn.contains("to_ascii_lowercase"), "clears_cookie must not allocate");
    assert!(store_fn.contains("eq_ignore_ascii_case(b\"max-age=0\")"), "clears_cookie must check max-age=0");

    let mw_fn = &rc[mw_idx..];
    let hit_pos = mw_fn.find("let inm_ref = req.headers()").expect("cache hit must borrow inm_ref");
    let owned_pos = mw_fn.find("map(str::to_owned)").expect("miss fallback may own inm");
    assert!(hit_pos < owned_pos, "inm_ref hit check must happen before String allocation");

    let out_dir = make_temp_dir("emitted_cache");
    for (rel, content) in &files {
        let full = out_dir.join(rel);
        if let Some(parent) = full.parent() {
            std::fs::create_dir_all(parent).unwrap();
        }
        std::fs::write(full, content).unwrap();
    }
    let target_dir = common::shared_emitted_target_dir();
    let test_out = common::run_cargo_offline_first(&["test", "--locked"], &out_dir.join("Cargo.toml"), Some(&target_dir), true);
    let stdout = String::from_utf8_lossy(&test_out.stdout).to_string();
    let stderr = String::from_utf8_lossy(&test_out.stderr).to_string();
    if test_out.status.success() {
        let _ = std::fs::remove_dir_all(&out_dir);
    }
    assert!(
        test_out.status.success(),
        "emitted app cargo test failed:\nSTDOUT:\n{stdout}\nSTDERR:\n{stderr}"
    );
}

#[test]
fn s4_http_cache_zero_copy_method_override_and_rack_defaults_oracle() {
    let app = r##"
application "perf_s4_http_oracle" do
  set :rust, :none
  database :sqlite, path: "perf_s4.sqlite3"
  use_layer :rack_defaults, security_headers: true, etag: true, refresh_cookies: ["r_tok"]
  use_layer :method_override
  view :home, template: "<p>hello-s4</p>"
  get "/", cache: :private do
    render :home
  end
  get "/preset-etag" do
    etag "\"preset-1\""
    text("preset")
  end
  get "/unauth" do
    text("nope", status: 401)
  end
  get "/auto-etag" do
    html("<p>auto-etag</p>")
  end
  post "/auto-etag" do
    html("<p>auto-etag</p>")
  end
  delete "/item" do
    text("deleted")
  end
  put "/item" do
    text("updated")
  end
end
"##;
    let ir = compile("config/application.rbst", app).expect("s4 app must compile");
    let mut files = emit_files(&ir);
    let rc = &files["src/response_cache.rs"];
    assert!(rc.contains("fn write_cache_key("), "write_cache_key helper must exist");
    assert!(rc.contains("static CACHE_KEY_BUF:"), "CACHE_KEY_BUF thread_local must exist");
    assert!(rc.contains("put_with_headers_arc("), "store_response must use put_with_headers_arc");
    assert!(rc.contains("Vec::from(bytes)"), "store_response must avoid bytes.to_vec() copy");

    let layers = &files["src/layers.rs"];
    assert!(layers.contains("pub enum MethodOverrideFuture<F>"), "MethodOverrideFuture must exist");
    assert!(layers.contains("let if_none_match = if is_get"), "r2r_rack_defaults must gate if_none_match on is_get");

    files.get_mut("src/main.rs").unwrap().push_str(S4_LIVE_TESTS);
    let out_dir = make_temp_dir("emitted_s4_http");
    for (rel, content) in &files {
        let full = out_dir.join(rel);
        if let Some(parent) = full.parent() {
            std::fs::create_dir_all(parent).unwrap();
        }
        std::fs::write(full, content).unwrap();
    }
    let target_dir = common::shared_emitted_target_dir();
    let test_out = common::run_cargo_offline_first(&["test", "--locked"], &out_dir.join("Cargo.toml"), Some(&target_dir), true);
    let stdout = String::from_utf8_lossy(&test_out.stdout).to_string();
    let stderr = String::from_utf8_lossy(&test_out.stderr).to_string();
    if test_out.status.success() {
        let _ = std::fs::remove_dir_all(&out_dir);
    }
    assert!(
        test_out.status.success(),
        "emitted s4 app cargo test failed:\nSTDOUT:\n{stdout}\nSTDERR:\n{stderr}"
    );
}

const S4_LIVE_TESTS: &str = r##"
#[cfg(test)]
mod s4_live_tests {
    use super::*;
    use tower::ServiceExt as _;

    #[tokio::test]
    async fn live_method_override_cache_and_rack_defaults() {
        let p = std::env::temp_dir().join(format!("r2r_s4_live_{}.sqlite3", std::process::id()));
        let _ = std::fs::remove_file(&p);
        std::env::set_var("DATABASE_PATH", &p);
        let mut dbh = db::open_db().await.expect("db");
        let _ = db::run_migrations(&mut dbh).await;
        let db_arc = std::sync::Arc::new(dbh);

        let build = || {
            let svc = routes::router(db_arc.clone());
            let svc = layers::apply_layers(svc)
                .layer(axum::middleware::from_fn(response_cache::cache_middleware));
            layers::apply_outer_layers(svc)
        };

        let r1 = build()
            .oneshot(axum::http::Request::builder().method("GET").uri("/").body(axum::body::Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(r1.status(), 200);
        assert_eq!(r1.headers().get("x-r2r-cache").unwrap(), "miss");

        let r2 = build()
            .oneshot(axum::http::Request::builder().method("GET").uri("/").body(axum::body::Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(r2.status(), 200);
        assert_eq!(r2.headers().get("x-r2r-cache").unwrap(), "hit");

        let r_etag_304 = build()
            .oneshot(
                axum::http::Request::builder()
                    .method("GET")
                    .uri("/preset-etag")
                    .header("if-none-match", "\"preset-1\"")
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_etag_304.status(), 304);

        let r_auto = build()
            .oneshot(
                axum::http::Request::builder()
                    .method("GET")
                    .uri("/auto-etag")
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_auto.status(), 200);
        let auto_etag = r_auto.headers().get("etag").unwrap().to_str().unwrap().to_string();

        let r_auto_304 = build()
            .oneshot(
                axum::http::Request::builder()
                    .method("GET")
                    .uri("/auto-etag")
                    .header("if-none-match", &auto_etag)
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_auto_304.status(), 304);

        let r_post_inm = build()
            .oneshot(
                axum::http::Request::builder()
                    .method("POST")
                    .uri("/auto-etag")
                    .header("if-none-match", &auto_etag)
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_post_inm.status(), 200);

        let r_401 = build()
            .oneshot(
                axum::http::Request::builder()
                    .method("GET")
                    .uri("/unauth")
                    .header("cookie", "r_tok=abc123")
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_401.status(), 401);
        assert!(r_401.headers().get_all("set-cookie").iter().any(|v| v.to_str().unwrap().starts_with("r_tok=abc123;")));

        let r_hdr_put = build()
            .oneshot(
                axum::http::Request::builder()
                    .method("POST")
                    .uri("/item")
                    .header("x-http-method-override", "PUT")
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_hdr_put.status(), 200);

        let r_form_del = build()
            .oneshot(
                axum::http::Request::builder()
                    .method("POST")
                    .uri("/item")
                    .header("content-type", "application/x-www-form-urlencoded")
                    .body(axum::body::Body::from("_method=DELETE"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_form_del.status(), 200);

        let _ = std::fs::remove_file(&p);
    }
}
"##;
