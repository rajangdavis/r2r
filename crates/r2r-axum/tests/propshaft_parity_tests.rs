//! Executable-oracle parity tests for Propshaft MIME types, `Last-Modified`, and digested `Link: preload`.

use r2r_axum::propshaft::mime_for_path;
use r2r_axum::{compile, emit_files};
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

use crate::common;

fn make_temp_dir(prefix: &str) -> PathBuf {
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let id = SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("r2r_axum_propshaft_{prefix}_{}_{}", std::process::id(), id));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn mime_for_path_matches_propshaft_extensions() {
    assert_eq!(mime_for_path("app.css"), "text/css");
    assert_eq!(mime_for_path("app.js"), "text/javascript");
    assert_eq!(mime_for_path("mod.mjs"), "text/javascript");
    assert_eq!(mime_for_path("pic.png"), "image/png");
    assert_eq!(mime_for_path("pic.webp"), "image/webp");
    assert_eq!(mime_for_path("anim.gif"), "image/gif");
    assert_eq!(mime_for_path("bell.mp3"), "audio/mpeg");
    assert_eq!(mime_for_path("chime.wav"), "audio/wav");
    assert_eq!(mime_for_path("tone.ogg"), "audio/ogg");
    assert_eq!(mime_for_path("app.js.map"), "application/json");
    assert_eq!(mime_for_path("site.webmanifest"), "application/manifest+json");
    assert_eq!(mime_for_path("feed.xml"), "application/xml");
    assert_eq!(mime_for_path("robots.txt"), "text/plain");
    assert_eq!(mime_for_path("index.html"), "text/html");
}

#[test]
fn preload_link_digests_rewrites_rack_defaults_entries() {
    let app_dir = make_temp_dir("preload");
    let pub_dir = app_dir.join("public");
    std::fs::create_dir_all(&pub_dir).unwrap();
    std::fs::create_dir_all(app_dir.join("config")).unwrap();
    std::fs::write(pub_dir.join("_reset.css"), b"*, *::before { box-sizing: border-box; }\n").unwrap();
    std::fs::write(pub_dir.join("app.css"), b"body { margin: 0; }\n").unwrap();

    let src = r##"
application "preload_app", version: "0.1.0" do
  set :rust, :none
  static "/assets", dir: "public", digest: true, max_age: 3600
  use_layer :rack_defaults, preload: %w[_reset.css /assets/app.css https://cdn.example/keep.css]
  get "/" do
    text "ok"
  end
end
"##;
    let cfg = app_dir.join("config/application.rbst");
    std::fs::write(&cfg, src).unwrap();
    let ir = compile(cfg.to_str().unwrap(), src).expect("preload app must compile");
    let files = emit_files(&ir);
    let layers_rs = &files["src/layers.rs"];

    let reset_url = &ir.html.options.asset_digests.iter().find(|(k, _)| k == "_reset.css").unwrap().1;
    let app_url = &ir.html.options.asset_digests.iter().find(|(k, _)| k == "app.css").unwrap().1;
    assert!(reset_url.starts_with("/assets/_reset-") && reset_url.ends_with(".css"));
    assert!(app_url.starts_with("/assets/app-") && app_url.ends_with(".css"));

    let expected_reset = format!("<{reset_url}>; rel=preload; as=style; nopush");
    let expected_app = format!("<{app_url}>; rel=preload; as=style; nopush");
    assert!(layers_rs.contains(&expected_reset), "missing digested _reset preload in:\n{layers_rs}");
    assert!(layers_rs.contains(&expected_app), "missing digested app preload in:\n{layers_rs}");
    assert!(layers_rs.contains("<https://cdn.example/keep.css>; rel=preload; as=style; nopush"), "missing external preload in:\n{layers_rs}");
    assert!(!layers_rs.contains("</assets/_reset.css>"), "undigested _reset.css leaked in:\n{layers_rs}");
    assert!(!layers_rs.contains("</assets/app.css>"), "undigested app.css leaked in:\n{layers_rs}");

    let _ = std::fs::remove_dir_all(&app_dir);
}

fn extract_fn_source(src: &str, sig_prefix: &str) -> String {
    let start = src.find(sig_prefix).unwrap_or_else(|| panic!("missing `{sig_prefix}`"));
    let tail = &src[start..];
    let mut depth = 0usize;
    let mut seen_open = false;
    for (i, ch) in tail.char_indices() {
        match ch {
            '{' => { depth += 1; seen_open = true; }
            '}' => {
                depth -= 1;
                if seen_open && depth == 0 {
                    return tail[..=i].to_string();
                }
            }
            _ => {}
        }
    }
    panic!("unclosed function `{sig_prefix}`");
}

#[test]
fn rails_propshaft_last_modified_http_date_and_live_oracle() {
    let app_dir = make_temp_dir("rails_propshaft");
    let pub_dir = app_dir.join("public");
    std::fs::create_dir_all(&pub_dir).unwrap();
    std::fs::create_dir_all(app_dir.join("config")).unwrap();
    std::fs::write(pub_dir.join("app.css"), b"body { color: #112233; }\n").unwrap();

    let src = r##"
application "rails_propshaft_app", version: "0.1.0" do
  set :rust, :none
  setting :secret_key, env: "SECRET_KEY_BASE", default: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef", secret: true
  cookies secret: :secret_key, format: :rails7
  static "/assets", dir: "public", digest: true, max_age: 3600
  use_layer :rack_defaults, preload: %w[app.css]
  get "/" do
    html "<!doctype html><html><body>ok</body></html>"
  end
end
"##;
    let cfg = app_dir.join("config/application.rbst");
    std::fs::write(&cfg, src).unwrap();
    let ir = compile(cfg.to_str().unwrap(), src).expect("rails propshaft app must compile");
    let mut files = emit_files(&ir);
    let routes_rs = &files["src/routes.rs"];

    assert!(routes_rs.contains("LAST_MODIFIED"), "expected LAST_MODIFIED in routes.rs");
    assert!(routes_rs.contains("IF_MODIFIED_SINCE"), "expected IF_MODIFIED_SINCE in routes.rs");
    assert!(routes_rs.contains("fn static_format_http_date("), "expected static_format_http_date in routes.rs");
    assert!(!routes_rs.contains("fn static_etag_matches("), "unexpected dead static_etag_matches in routes.rs");
    let serve_fn = extract_fn_source(routes_rs, "pub async fn serve_static_0(");
    assert!(!serve_fn.contains("header::ETAG"), "Rails Propshaft serve_static_0 must not emit header::ETAG:\n{serve_fn}");

    // Standalone rustc -Dwarnings oracle for static_format_http_date
    let http_date_fn = extract_fn_source(routes_rs, "fn static_format_http_date(");
    let oracle_rs = format!(
        "{http_date_fn}\nfn main() {{\n\
         \x20   use std::time::{{Duration, UNIX_EPOCH}};\n\
         \x20   assert_eq!(static_format_http_date(UNIX_EPOCH), \"Thu, 01 Jan 1970 00:00:00 GMT\");\n\
         \x20   assert_eq!(static_format_http_date(UNIX_EPOCH + Duration::from_secs(1_709_210_096)), \"Thu, 29 Feb 2024 12:34:56 GMT\");\n\
         \x20   assert_eq!(static_format_http_date(UNIX_EPOCH + Duration::from_secs(1_772_467_200)), \"Mon, 02 Mar 2026 16:00:00 GMT\");\n\
         }}\n"
    );
    let oracle_dir = make_temp_dir("http_date_oracle");
    let oracle_src = oracle_dir.join("http_date_oracle.rs");
    let oracle_bin = oracle_dir.join("http_date_oracle");
    std::fs::write(&oracle_src, oracle_rs).unwrap();
    let rc = Command::new("rustc")
        .args(["--edition", "2021", "-Dwarnings", "-o"])
        .arg(&oracle_bin)
        .arg(&oracle_src)
        .output()
        .expect("rustc must run");
    assert!(rc.status.success(), "rustc failed:\n{}", String::from_utf8_lossy(&rc.stderr));
    let run_out = Command::new(&oracle_bin).output().expect("oracle bin must run");
    assert!(run_out.status.success(), "http_date oracle failed:\n{}", String::from_utf8_lossy(&run_out.stderr));

    // Full emitted crate cargo test --locked with RUSTFLAGS=-Dwarnings
    let css_entry = ir.static_assets.iter().find(|a| a.url_rel.starts_with("app-") && a.url_rel.ends_with(".css")).unwrap();
    let css_url = format!("/assets/{}", css_entry.url_rel);
    let live_tests = LIVE_PROPSHAFT_TESTS.replace("__CSS_URL__", &css_url);
    files.get_mut("src/main.rs").unwrap().push_str(&live_tests);

    let out_dir = make_temp_dir("emitted_rails");
    for (rel, content) in &files {
        let full = out_dir.join(rel);
        if let Some(p) = full.parent() { std::fs::create_dir_all(p).unwrap(); }
        std::fs::write(full, content).unwrap();
    }
    for (rel, bytes) in &ir.emitted_binaries {
        let full = out_dir.join(rel);
        if let Some(p) = full.parent() { std::fs::create_dir_all(p).unwrap(); }
        std::fs::write(full, bytes).unwrap();
    }
    let target_dir = common::shared_emitted_target_dir();
    let test_out = common::run_cargo_offline_first(&["test", "--locked"], &out_dir.join("Cargo.toml"), Some(&target_dir), true);
    assert!(
        test_out.status.success(),
        "emitted crate failed RUSTFLAGS=-Dwarnings cargo test --locked:\nSTDOUT:\n{}\nSTDERR:\n{}",
        String::from_utf8_lossy(&test_out.stdout),
        String::from_utf8_lossy(&test_out.stderr),
    );

    let _ = std::fs::remove_dir_all(&app_dir);
    let _ = std::fs::remove_dir_all(&oracle_dir);
    let _ = std::fs::remove_dir_all(&out_dir);
}

#[test]
fn non_rails_static_mount_keeps_etag_and_if_none_match() {
    let app_dir = make_temp_dir("non_rails");
    let pub_dir = app_dir.join("public");
    std::fs::create_dir_all(&pub_dir).unwrap();
    std::fs::create_dir_all(app_dir.join("config")).unwrap();
    std::fs::write(pub_dir.join("app.css"), b"body { color: #334455; }\n").unwrap();

    let src = r##"
application "non_rails_app", version: "0.1.0" do
  set :rust, :none
  static "/assets", dir: "public", digest: true, max_age: 3600
  get "/" do
    text "ok"
  end
end
"##;
    let cfg = app_dir.join("config/application.rbst");
    std::fs::write(&cfg, src).unwrap();
    let ir = compile(cfg.to_str().unwrap(), src).expect("non-rails app must compile");
    let files = emit_files(&ir);
    let routes_rs = &files["src/routes.rs"];

    assert!(routes_rs.contains("header::ETAG"), "non-rails static mount must emit header::ETAG");
    assert!(routes_rs.contains("fn static_etag_matches("), "non-rails static mount must emit static_etag_matches");
    assert!(!routes_rs.contains("fn static_format_http_date("), "non-rails static mount must not emit dead static_format_http_date");
    assert!(!routes_rs.contains("LAST_MODIFIED"), "non-rails static mount must not emit LAST_MODIFIED");

    let _ = std::fs::remove_dir_all(&app_dir);
}

const LIVE_PROPSHAFT_TESTS: &str = r##"
#[cfg(test)]
mod propshaft_parity_e2e {
    use super::*;
    use std::io::{Read as _, Write as _};

    fn parse_http(raw: &str) -> (String, Vec<(String, String)>, String) {
        let (head, body) = raw.split_once("\r\n\r\n").unwrap();
        let mut lines = head.split("\r\n");
        let status = lines.next().unwrap().to_string();
        let headers = lines.filter_map(|l| l.split_once(':').map(|(k, v)| (k.trim().to_ascii_lowercase(), v.trim().to_string()))).collect();
        (status, headers, body.to_string())
    }

    #[tokio::test]
    async fn rails_propshaft_serves_last_modified_304_and_digested_preload() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let app = layers::apply_layers(routes::router());
        tokio::spawn(async move { let _ = axum::serve(listener, app).await; });
        let req_raw = |raw: String| tokio::task::spawn_blocking(move || {
            let mut s = std::net::TcpStream::connect(addr).unwrap();
            s.write_all(raw.as_bytes()).unwrap();
            let mut buf = Vec::new();
            s.read_to_end(&mut buf).unwrap();
            String::from_utf8_lossy(&buf).into_owned()
        });

        let r_root = req_raw("GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n".to_string()).await.unwrap();
        let (s_root, h_root, _) = parse_http(&r_root);
        assert!(s_root.starts_with("HTTP/1.1 200"), "s_root={s_root}");
        let link = h_root.iter().find(|(k, _)| k == "link").map(|(_, v)| v.as_str()).unwrap_or("");
        assert!(link.contains("<__CSS_URL__>; rel=preload; as=style; nopush"), "unexpected Link header: {link}");

        let r_css = req_raw("GET __CSS_URL__ HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n".to_string()).await.unwrap();
        let (s_css, h_css, b_css) = parse_http(&r_css);
        assert!(s_css.starts_with("HTTP/1.1 200"), "s_css={s_css}");
        assert_eq!(h_css.iter().find(|(k, _)| k == "content-type").map(|(_, v)| v.as_str()), Some("text/css"));
        assert_eq!(h_css.iter().find(|(k, _)| k == "cache-control").map(|(_, v)| v.as_str()), Some("max-age=3600, public"));
        assert!(!h_css.iter().any(|(k, _)| k == "etag"), "Rails Propshaft asset must not emit ETag: {h_css:?}");
        let lm = h_css.iter().find(|(k, _)| k == "last-modified").map(|(_, v)| v.clone()).expect("Last-Modified must be present");
        assert!(lm.ends_with(" GMT"), "expected IMF-fixdate, got: {lm}");
        assert!(b_css.contains("color: #112233"), "b_css={b_css}");

        let r_304 = req_raw(format!("GET __CSS_URL__ HTTP/1.1\r\nHost: localhost\r\nIf-Modified-Since: {lm}\r\nConnection: close\r\n\r\n")).await.unwrap();
        let (s_304, h_304, b_304) = parse_http(&r_304);
        assert!(s_304.starts_with("HTTP/1.1 304"), "s_304={s_304}");
        assert_eq!(h_304.iter().find(|(k, _)| k == "last-modified").map(|(_, v)| v.as_str()), Some(lm.as_str()));
        assert_eq!(h_304.iter().find(|(k, _)| k == "cache-control").map(|(_, v)| v.as_str()), Some("max-age=3600, public"));
        assert!(b_304.is_empty(), "304 body must be empty: {b_304:?}");

        let r_miss = req_raw("GET __CSS_URL__ HTTP/1.1\r\nHost: localhost\r\nIf-Modified-Since: Thu, 01 Jan 1970 00:00:00 GMT\r\nConnection: close\r\n\r\n".to_string()).await.unwrap();
        let (s_miss, _, _) = parse_http(&r_miss);
        assert!(s_miss.starts_with("HTTP/1.1 200"), "s_miss={s_miss}");
    }
}
"##;
