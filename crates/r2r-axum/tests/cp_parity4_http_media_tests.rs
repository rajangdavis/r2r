use r2r_axum::{compile, emit};
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};

use crate::common;

static TMP_COUNTER: AtomicUsize = AtomicUsize::new(0);

fn make_temp_dir(prefix: &str) -> PathBuf {
    let id = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("r2r_axum_cp_parity4_{prefix}_{}_{}", std::process::id(), id));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn cp_parity4_http_media_and_redirect_compiled_e2e() {
    let app_dir = make_temp_dir("e2e");
    let pub_dir = app_dir.join("public");
    std::fs::create_dir_all(&pub_dir).unwrap();
    std::fs::create_dir_all(app_dir.join("config")).unwrap();
    std::fs::write(pub_dir.join("app.css"), b"0123456789abcdef").unwrap();
    std::fs::write(pub_dir.join("404.html"), b"<html><body>404</body></html>").unwrap();
    std::fs::write(pub_dir.join("notes.txt"), b"hello-serve-file").unwrap();

    let src = r##"
application "cp_parity4_e2e", version: "0.1.0" do
  set :rust, :none
  set :max_upload_bytes, 1_048_576
  setting :secret_key, env: "SECRET_KEY_BASE", default: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef", secret: true
  cookies secret: :secret_key, format: :rails7
  file "public/404.html", as: :page_404
  serve_file "/404.html", from: "public/404.html"
  serve_file "/notes.txt", from: "public/notes.txt"
  static "/assets", dir: "public", digest: true, max_age: 3600
  use_layer :front, enabled: :front, cache_mb: 16
  get "/redir" do
    redirect_to "/next"
  end
  get "/flash_redir" do
    redirect_to "/after_flash", notice: "hi"
  end
  get "/" do
    text "ok"
  end
end
"##;
    let cfg = app_dir.join("config/application.rbst");
    std::fs::write(&cfg, src).unwrap();
    let ir = compile(cfg.to_str().unwrap(), src).expect("cp_parity4 app must compile");
    let mut files = emit::files(&ir);

    let css_entry = ir.static_assets.iter().find(|a| a.url_rel.starts_with("app-") && a.url_rel.ends_with(".css")).unwrap();
    let css_url = format!("/assets/{}", css_entry.url_rel);
    let live_tests = LIVE_E2E_TESTS.replace("__CSS_URL__", &css_url);
    files.get_mut("src/main.rs").unwrap().push_str(&live_tests);

    let out_dir = make_temp_dir("emitted");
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
    let _ = std::fs::remove_dir_all(&out_dir);
}

#[test]
fn cp_parity4_sql_redirect_variants_compile_and_emit_html_content_type() {
    let app_dir = make_temp_dir("sql_redir");
    std::fs::create_dir_all(app_dir.join("config")).unwrap();

    let src = r##"
application "cp_parity4_sql_redir", version: "0.1.0" do
  set :rust, :none
  set :max_upload_bytes, 1_048_576
  database :sqlite, path: ":memory:"
  setting :secret_key, env: "SECRET_KEY_BASE", default: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef", secret: true
  cookies secret: :secret_key, format: :rails7
  table :items do
    column :id, :bigint, primary_key: true
    column :name, :string, null: false
  end
  model :Item, table: :items
  application_controller do
    rescue_from(ActiveRecord::RecordNotFound) { redirect_to("/missing") }
  end
  get "/items/:id" do
    item = Item.find(params[:id])
    if item.name == "go"
      redirect_to "/gone"
    else
      text item.name
    end
  end
  post "/items" do
    redirect_to "/items/1", notice: "created"
  end
end
"##;
    let cfg = app_dir.join("config/application.rbst");
    std::fs::write(&cfg, src).unwrap();
    let ir = compile(cfg.to_str().unwrap(), src).expect("sql redirect app must compile");
    let files = emit::files(&ir);
    let routes_rs = &files["src/routes.rs"];
    assert!(routes_rs.contains("text/html; charset=utf-8"), "expected redirect content-type in routes.rs");

    let out_dir = make_temp_dir("sql_emitted");
    for (rel, content) in &files {
        let full = out_dir.join(rel);
        if let Some(p) = full.parent() { std::fs::create_dir_all(p).unwrap(); }
        std::fs::write(full, content).unwrap();
    }
    let target_dir = common::shared_emitted_target_dir();
    let check_out = common::run_cargo_offline_first(&["check", "--locked"], &out_dir.join("Cargo.toml"), Some(&target_dir), true);
    assert!(
        check_out.status.success(),
        "sql redirect crate failed RUSTFLAGS=-Dwarnings cargo check --locked:\nSTDOUT:\n{}\nSTDERR:\n{}",
        String::from_utf8_lossy(&check_out.stdout),
        String::from_utf8_lossy(&check_out.stderr),
    );
    let _ = std::fs::remove_dir_all(&app_dir);
    let _ = std::fs::remove_dir_all(&out_dir);
}

const LIVE_E2E_TESTS: &str = r##"
#[cfg(test)]
mod cp_parity4_e2e {
    use super::*;
    use std::io::{Read as _, Write as _};

    fn parse_http(raw: &[u8]) -> (String, Vec<(String, String)>, Vec<u8>) {
        let split_pos = raw.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
        let head = std::str::from_utf8(&raw[..split_pos]).unwrap();
        let body = raw[split_pos + 4..].to_vec();
        let mut lines = head.split("\r\n");
        let status = lines.next().unwrap().to_string();
        let headers = lines.filter_map(|l| l.split_once(':').map(|(k, v)| (k.trim().to_ascii_lowercase(), v.trim().to_string()))).collect();
        (status, headers, body)
    }

    #[tokio::test]
    async fn redirects_serve_file_ranges_and_image_metadata_work() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let app = layers::apply_layers(routes::router());
        tokio::spawn(async move { let _ = axum::serve(listener, app).await; });
        let req_raw = |raw: String| tokio::task::spawn_blocking(move || {
            let mut s = std::net::TcpStream::connect(addr).unwrap();
            s.write_all(raw.as_bytes()).unwrap();
            let mut buf = Vec::new();
            s.read_to_end(&mut buf).unwrap();
            buf
        });

        for (path, expected_loc) in [("/redir", "/next"), ("/flash_redir", "/after_flash")] {
            let raw = req_raw(format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")).await.unwrap();
            let (status, hdrs, _) = parse_http(&raw);
            assert!(status.starts_with("HTTP/1.1 302"), "{path}: {status}");
            assert_eq!(hdrs.iter().find(|(k, _)| k == "location").map(|(_, v)| v.as_str()), Some(expected_loc));
            assert_eq!(hdrs.iter().find(|(k, _)| k == "content-type").map(|(_, v)| v.as_str()), Some("text/html; charset=utf-8"));
        }

        let raw_404 = req_raw("GET /404.html HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n".to_string()).await.unwrap();
        let (s_404, h_404, _) = parse_http(&raw_404);
        assert!(s_404.starts_with("HTTP/1.1 200"), "s_404={s_404}");
        assert_eq!(h_404.iter().find(|(k, _)| k == "content-type").map(|(_, v)| v.as_str()), Some("text/html"));
        assert!(h_404.iter().find(|(k, _)| k == "last-modified").is_some_and(|(_, v)| v.ends_with(" GMT")));

        let raw_txt = req_raw("GET /notes.txt HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n".to_string()).await.unwrap();
        let (s_txt, h_txt, b_txt) = parse_http(&raw_txt);
        assert!(s_txt.starts_with("HTTP/1.1 200"), "s_txt={s_txt}");
        assert_eq!(h_txt.iter().find(|(k, _)| k == "content-type").map(|(_, v)| v.as_str()), Some("text/plain; charset=utf-8"));
        assert!(h_txt.iter().find(|(k, _)| k == "last-modified").is_some_and(|(_, v)| v.ends_with(" GMT")));
        assert_eq!(b_txt, b"hello-serve-file");

        let raw_206 = req_raw("GET __CSS_URL__ HTTP/1.1\r\nHost: localhost\r\nRange: bytes=0-3\r\nAccept-Encoding: gzip\r\nConnection: close\r\n\r\n".to_string()).await.unwrap();
        let (s_206, h_206, b_206) = parse_http(&raw_206);
        assert!(s_206.starts_with("HTTP/1.1 206"), "s_206={s_206}");
        assert_eq!(h_206.iter().find(|(k, _)| k == "content-range").map(|(_, v)| v.as_str()), Some("bytes 0-3/16"));
        assert_eq!(h_206.iter().find(|(k, _)| k == "x-cache").map(|(_, v)| v.as_str()), Some("bypass"));
        assert_eq!(h_206.iter().find(|(k, _)| k == "vary").map(|(_, v)| v.as_str()), Some("accept-encoding, accept-encoding"));
        assert!(!h_206.iter().any(|(k, _)| k == "content-encoding"), "206 must not gzip: {h_206:?}");
        assert!(!h_206.iter().any(|(k, _)| k == "accept-ranges"), "must not emit Accept-Ranges: {h_206:?}");
        assert_eq!(b_206, b"0123");

        let raw_sfx = req_raw("GET __CSS_URL__ HTTP/1.1\r\nHost: localhost\r\nRange: bytes=-4\r\nConnection: close\r\n\r\n".to_string()).await.unwrap();
        let (s_sfx, h_sfx, b_sfx) = parse_http(&raw_sfx);
        assert!(s_sfx.starts_with("HTTP/1.1 206"), "s_sfx={s_sfx}");
        assert_eq!(h_sfx.iter().find(|(k, _)| k == "content-range").map(|(_, v)| v.as_str()), Some("bytes 12-15/16"));
        assert_eq!(b_sfx, b"cdef");

        let raw_416 = req_raw("GET __CSS_URL__ HTTP/1.1\r\nHost: localhost\r\nRange: bytes=99-120\r\nConnection: close\r\n\r\n".to_string()).await.unwrap();
        let (s_416, h_416, _) = parse_http(&raw_416);
        assert!(s_416.starts_with("HTTP/1.1 416"), "s_416={s_416}");
        assert_eq!(h_416.iter().find(|(k, _)| k == "content-range").map(|(_, v)| v.as_str()), Some("bytes */16"));

        let mut png = vec![0x89, b'P', b'N', b'G', b'\r', b'\n', 0x1a, b'\n', 0, 0, 0, 13, b'I', b'H', b'D', b'R'];
        png.extend_from_slice(&320u32.to_be_bytes());
        png.extend_from_slice(&240u32.to_be_bytes());
        assert_eq!(web_runtime::r2r_image_dimensions(&png), Some((320, 240)));

        let mut gif = b"GIF89a".to_vec();
        gif.extend_from_slice(&640u16.to_le_bytes());
        gif.extend_from_slice(&480u16.to_le_bytes());
        assert_eq!(web_runtime::r2r_image_dimensions(&gif), Some((640, 480)));

        let jpeg = vec![
            0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x04, 0x00, 0x00,
            0xFF, 0xC0, 0x00, 0x0B, 0x08, 0x01, 0xE0, 0x02, 0x80, 0x03, 0x01, 0x11, 0x00,
            0xFF, 0xD9,
        ];
        assert_eq!(web_runtime::r2r_image_dimensions(&jpeg), Some((640, 480)));

        let mut webp_vp8 = b"RIFF\x1e\x00\x00\x00WEBPVP8 \x10\x00\x00\x00\x00\x00\x00\x9d\x01\x2a".to_vec();
        webp_vp8.extend_from_slice(&120u16.to_le_bytes());
        webp_vp8.extend_from_slice(&90u16.to_le_bytes());
        assert_eq!(web_runtime::r2r_image_dimensions(&webp_vp8), Some((120, 90)));

        let mut webp_vp8l = b"RIFF\x14\x00\x00\x00WEBPVP8L\x08\x00\x00\x00\x2f".to_vec();
        let packed: u32 = (79 & 0x3FFF) | ((59 & 0x3FFF) << 14);
        webp_vp8l.extend_from_slice(&packed.to_le_bytes());
        assert_eq!(web_runtime::r2r_image_dimensions(&webp_vp8l), Some((80, 60)));

        let mut webp_vp8x = b"RIFF\x1e\x00\x00\x00WEBPVP8X\x0a\x00\x00\x00\x00\x00\x00\x00".to_vec();
        webp_vp8x.extend_from_slice(&[99, 0, 0, 49, 0, 0]);
        assert_eq!(web_runtime::r2r_image_dimensions(&webp_vp8x), Some((100, 50)));

        let store_dir = std::env::temp_dir().join(format!("r2r_store_meta_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&store_dir);
        let up_png = web_runtime::UploadedFile { field_name: "file".to_string(), filename: "a.png".to_string(), content_type: "image/png".to_string(), bytes: bytes::Bytes::from(png) };
        let stored_png = up_png.store_file(store_dir.to_str().unwrap());
        assert_eq!(stored_png.metadata, "{\"identified\":true,\"width\":320,\"height\":240,\"analyzed\":true}");
        let up_txt = web_runtime::UploadedFile { field_name: "file".to_string(), filename: "a.txt".to_string(), content_type: "text/plain".to_string(), bytes: bytes::Bytes::from_static(b"plain text") };
        let stored_txt = up_txt.store_file(store_dir.to_str().unwrap());
        assert_eq!(stored_txt.metadata, "{}");
        let up_trunc = web_runtime::UploadedFile { field_name: "file".to_string(), filename: "bad.png".to_string(), content_type: "image/png".to_string(), bytes: bytes::Bytes::from_static(b"\x89PNG\r\n\x1a\n") };
        assert_eq!(up_trunc.store_file(store_dir.to_str().unwrap()).metadata, "{}");
        let _ = std::fs::remove_dir_all(&store_dir);
    }
}
"##;