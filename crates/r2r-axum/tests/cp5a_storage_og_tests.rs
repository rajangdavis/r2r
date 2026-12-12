//! Compile-time wiring, dep-bloat, binary-file rejection, and live `-Dwarnings --locked --offline` CP5a oracle tests.
#![forbid(unsafe_code)]

use r2r_axum::{compile, emit};
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};

static TMP_COUNTER: AtomicUsize = AtomicUsize::new(0);

fn make_temp_dir(prefix: &str) -> PathBuf {
    let id = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("r2r_axum_cp5a_{prefix}_{}_{}", std::process::id(), id));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn plain_app_has_zero_cp5a_dep_and_module_bloat() {
    let ir = compile(
        "plain.rbst",
        "application \"plain\" do\n  get \"/\" do\n    text(\"ok\")\n  end\nend\n",
    )
    .expect("plain app must compile");
    let files = emit::files(&ir);
    for rel in ["src/active_storage.rs", "src/image_variant.rs", "src/opengraph.rs", "src/rails_crypto.rs"] {
        assert!(!files.contains_key(rel), "plain app must not emit {rel}");
    }
    let toml = &files["Cargo.toml"];
    for dep in ["md-5", "libloading", "reqwest", "scraper", "ring", "base64", "\"fs\""] {
        assert!(!toml.contains(dep), "plain app Cargo.toml must not contain {dep}:\n{toml}");
    }
}

#[test]
fn view_only_signed_and_storage_helpers_wire_deps_and_modules() {
    let signed_src = r##"
application "view_signed" do
  setting :secret_key, env: "SECRET_KEY_BASE", default: "view-only-secret-0123456789abcdef"
  view :badge, locals: { uid: :i64 }, template: "<span>{{ rails_signed_id uid, purpose: \"join\", secret: :secret_key }}</span>"
  get "/" do
    render :badge, locals: { uid: 7 }
  end
end
"##;
    let ir_signed = compile("view_signed.rbst", signed_src).expect("view-only signed app must compile");
    let files_signed = emit::files(&ir_signed);
    assert!(files_signed.contains_key("src/rails_crypto.rs"), "view rails_signed_id must emit src/rails_crypto.rs");
    assert!(!files_signed.contains_key("src/active_storage.rs"), "view rails_signed_id must not emit src/active_storage.rs");
    assert!(files_signed["Cargo.toml"].contains("ring = \"0.17\""));
    assert!(files_signed["Cargo.toml"].contains("base64 = \"0.22\""));
    assert!(!files_signed["Cargo.toml"].contains("md-5"));
    assert!(files_signed["src/views.rs"].contains("view-only-secret-0123456789abcdef"));

    let blob_src = r##"
application "view_blob" do
  setting :secret_key, env: "SECRET_KEY_BASE", default: "blob-view-secret-0123456789abcdef"
  view :card, locals: { bid: :i64 }, template: "<img src=\"/blobs/{{ active_storage_blob_id bid, secret: :secret_key }}\">"
  get "/" do
    render :card, locals: { bid: 9 }
  end
end
"##;
    let ir_blob = compile("view_blob.rbst", blob_src).expect("view-only blob app must compile");
    let files_blob = emit::files(&ir_blob);
    assert!(files_blob.contains_key("src/active_storage.rs"), "view active_storage_blob_id must emit src/active_storage.rs");
    assert!(files_blob.contains_key("src/rails_crypto.rs"), "view active_storage_blob_id must emit src/rails_crypto.rs");
    let toml = &files_blob["Cargo.toml"];
    assert!(toml.contains("ring = \"0.17\""));
    assert!(toml.contains("base64 = \"0.22\""));
    assert!(toml.contains("md-5 = \"0.10\""));
    assert!(toml.contains("\"fs\""));
}

#[test]
fn rejects_file_text_on_binary_embedded_file_with_e_axum_static() {
    let dir = make_temp_dir("bin_reject");
    let raw_bytes: [u8; 6] = [0x89, 0x50, 0x4E, 0x47, 0xFF, 0x00];
    std::fs::write(dir.join("logo.bin"), raw_bytes).unwrap();
    let bad_src = r##"
application "bin_bad" do
  file "logo.bin", as: :logo, binary: true
  get "/bad" do
    text(file_text(:logo))
  end
end
"##;
    let bad_path = dir.join("app.rbst");
    std::fs::write(&bad_path, bad_src).unwrap();
    let err = compile(&bad_path.to_string_lossy(), bad_src).expect_err("file_text on binary file must fail");
    assert_eq!(err.diagnostics.first().and_then(|d| d.code.as_deref()), Some("E-AXUM-STATIC"));
    let virt_err = compile("virtual_bin_bad.rbst", bad_src).expect_err("virtual compile must also reject file_text on binary file");
    assert_eq!(virt_err.diagnostics.first().and_then(|d| d.code.as_deref()), Some("E-AXUM-STATIC"));

    let ok_src = r##"
application "bin_ok" do
  file "logo.bin", as: :logo, binary: true
  get "/logo" do
    send_file(file_path(:logo), content_type: "application/octet-stream")
  end
end
"##;
    let ok_path = dir.join("ok.rbst");
    std::fs::write(&ok_path, ok_src).unwrap();
    let ir = compile(&ok_path.to_string_lossy(), ok_src).expect("file_path on binary file must compile");
    let files = emit::files(&ir);
    let routes = &files["src/routes.rs"];
    assert!(routes.contains("pub const EMBEDDED_FILE_LOGO_PATH: &str = \"logo.bin\";"));
    assert!(!routes.contains("pub const EMBEDDED_FILE_LOGO: &str"), "binary file must not emit text const");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn cp5a_live_storage_variant_og_views_and_turbo_frame_oracle() {
    let app_dir = make_temp_dir("oracle_src");
    let logo_bytes: [u8; 6] = [0x89, 0x50, 0x4E, 0x47, 0xFF, 0x00];
    std::fs::write(app_dir.join("logo.bin"), logo_bytes).unwrap();

    let src = r##"
application "cp5a_oracle_app" do
  setting :secret_key, env: "SECRET_KEY_BASE", default: "cp5a-test-secret-0123456789abcdef"
  set :layout, :application
  set :turbo_frame_layout, :frame
  file "logo.bin", as: :logo, binary: true

  layout :application, template: "<main data-layout=\"app\">{{ yield }}</main>"
  layout :frame, template: "<turbo-frame-layout>{{ yield }}</turbo-frame-layout>"
  partial :chip, locals: { label: :string }, template: "<em>{{ label }}</em>"
  view :page, locals: { uid: :i64, bid: :i64 }, template: "{% link_to \"/u/{{ rails_signed_id uid, purpose: \"avatar\", secret: :secret_key }}\", class: \"av\" %}Avatar{% endlink_to %}|{% button_to \"/rm/{{ uid }}\", method: \"delete\", class: \"del\" %}Remove{% endbutton_to %}|{% form_with url: \"/up\", method: \"post\", multipart: true %}<input>{% endform_with %}|sgid={{ rails_signed_global_id \"User\", uid, app: \"campfire\", secret: :secret_key }}|blob={{ active_storage_blob_id bid, secret: :secret_key }}|var={{ active_storage_variation \"png\", resize_to_limit: [64, 64], secret: :secret_key }}"

  get "/page" do
    render :page, locals: { uid: 42, bid: 77 }
  end

  get "/page_no_frame" do
    render :page, frame_layout: false, locals: { uid: 42, bid: 77 }
  end

  get "/chip" do
    render partial: :chip, locals: { label: "ok" }
  end

  get "/storage_roundtrip" do
    k = active_storage_key()
    bid = active_storage_blob_id(77, secret: :secret_key)
    vid = active_storage_verified_id(bid, secret: :secret_key)
    vtok = active_storage_variation("webp", resize_to_limit: [120, 90], secret: :secret_key)
    dpath = active_storage_disk_path(k, "hi there.png", "image/png", secret: :secret_key)
    disp = inline_disposition("report 1.pdf")
    render json: { key: k, bid: bid, vid: vid, vtok: vtok, dpath: dpath, disp: disp }
  end

  get "/verify_key/:tok" do
    k = active_storage_verified_key(params[:tok], secret: :secret_key)
    render json: { key: k }
  end

  post "/direct_upload_url" do
    url = active_storage_direct_upload_url(params[:key], params[:ct], params[:size], params[:checksum], secret: :secret_key)
    text(url)
  end

  put "/rails/active_storage/disk/:token" do
    code = active_storage_disk_upload(params[:token], params[:root], secret: :secret_key)
    head(code)
  end

  get "/variant_probe" do
    variant = image_variant(params[:path], "pic.png", 64, 64)
    fname = variant&.filename || ""
    sz = variant&.size || 0
    stored = variant.store(params[:root])
    render json: { is_nil: variant.nil?, is_present: variant.present?, filename: fname, size: sz, stored: stored }
  end

  get "/og_probe" do
    og = opengraph_unfurl(params[:url])
    render json: { og: og }
  end

  get "/logo" do
    send_file(file_path(:logo), content_type: "application/octet-stream")
  end
end
"##;
    let spec_path = app_dir.join("app.rbst");
    std::fs::write(&spec_path, src).unwrap();
    let ir = compile(&spec_path.to_string_lossy(), src).expect("CP5a oracle app must compile");
    let mut files = emit::files(&ir);
    assert!(files.contains_key("src/active_storage.rs"));
    assert!(files.contains_key("src/image_variant.rs"));
    assert!(files.contains_key("src/opengraph.rs"));
    assert!(files.contains_key("src/rails_crypto.rs"));
    assert!(files.contains_key("Cargo.lock"), "CP5a app must emit pinned Cargo.lock");
    files.get_mut("src/main.rs").unwrap().push_str(CP5A_LIVE_ORACLE_TESTS);

    let out_dir = make_temp_dir("emitted_crate");
    for (rel, content) in &files {
        let full = out_dir.join(rel);
        if let Some(parent) = full.parent() {
            std::fs::create_dir_all(parent).unwrap();
        }
        std::fs::write(full, content).unwrap();
    }
    std::fs::write(out_dir.join("logo.bin"), logo_bytes).unwrap();
    let _ = std::fs::remove_dir_all(&app_dir);

    let target_dir = std::env::var_os("CARGO_TARGET_DIR")
        .map(|d| PathBuf::from(d).join("axum_emitted_cp5a"))
        .unwrap_or_else(|| std::env::temp_dir().join("r2r_axum_emitted_cp5a"));
    let test_out = Command::new("cargo")
        .current_dir(&out_dir)
        .args(["test", "--locked", "--offline", "--manifest-path"])
        .arg(out_dir.join("Cargo.toml"))
        .arg("--target-dir")
        .arg(&target_dir)
        .env("RUSTFLAGS", "-Dwarnings")
        .output()
        .expect("cargo test should run");
    let _ = std::fs::remove_dir_all(&out_dir);
    assert!(
        test_out.status.success(),
        "CP5a emitted crate failed RUSTFLAGS=-Dwarnings cargo test --locked --offline:\nSTDOUT:\n{}\nSTDERR:\n{}",
        String::from_utf8_lossy(&test_out.stdout),
        String::from_utf8_lossy(&test_out.stderr),
    );
}

const CP5A_LIVE_ORACLE_TESTS: &str = r##"
#[cfg(test)]
mod cp5a_oracle {
    use super::*;
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    const SECRET: &[u8] = b"cp5a-test-secret-0123456789abcdef";

    async fn raw_http(addr: std::net::SocketAddr, req: &[u8]) -> (u16, Vec<u8>) {
        let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        stream.write_all(req).await.unwrap();
        let mut buf = Vec::new();
        stream.read_to_end(&mut buf).await.unwrap();
        let split = buf.windows(4).position(|w| w == b"\r\n\r\n").expect("http header split");
        let head = String::from_utf8_lossy(&buf[..split]);
        let status: u16 = head.lines().next().unwrap().split_whitespace().nth(1).unwrap().parse().unwrap();
        (status, buf[split + 4..].to_vec())
    }

    fn sign_active_storage_raw(secret: &[u8], envelope_json: &str) -> String {
        use base64::Engine;
        let mut derived = [0u8; 64];
        let iters = std::num::NonZeroU32::new(1_000).unwrap();
        ring::pbkdf2::derive(ring::pbkdf2::PBKDF2_HMAC_SHA256, iters, b"ActiveStorage", secret, &mut derived);
        let b64 = base64::engine::general_purpose::STANDARD.encode(envelope_json.as_bytes());
        let key = ring::hmac::Key::new(ring::hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, &derived);
        let tag = ring::hmac::sign(&key, b64.as_bytes());
        let mut hex = String::with_capacity(40);
        for b in tag.as_ref() {
            hex.push_str(&format!("{b:02x}"));
        }
        format!("{b64}--{hex}")
    }

    #[test]
    fn active_storage_expiry_and_opengraph_helpers_fail_closed() {
        let expired = sign_active_storage_raw(
            SECRET,
            "{\"_rails\":{\"data\":77,\"exp\":\"2020-01-01T00:00:00.000Z\",\"pur\":\"blob_id\"}}",
        );
        assert_eq!(active_storage::active_storage_verified_id(SECRET, &expired), None);
        let malformed = sign_active_storage_raw(
            SECRET,
            "{\"_rails\":{\"data\":77,\"exp\":\"9999-not-a-timestamp\",\"pur\":\"blob_id\"}}",
        );
        assert_eq!(active_storage::active_storage_verified_id(SECRET, &malformed), None);
        let wrong_pur = sign_active_storage_raw(
            SECRET,
            "{\"_rails\":{\"data\":77,\"pur\":\"other\"}}",
        );
        assert_eq!(active_storage::active_storage_verified_id(SECRET, &wrong_pur), None);

        for blocked in ["127.0.0.1", "10.0.0.1", "172.16.5.1", "192.168.1.1", "169.254.169.254", "100.64.0.1", "::1", "fc00::1", "fe80::1", "::ffff:127.0.0.1"] {
            let ip: std::net::IpAddr = blocked.parse().unwrap();
            assert!(opengraph::is_blocked_ip(ip), "{blocked} must be blocked");
        }
        assert!(!opengraph::is_blocked_ip("93.184.216.34".parse().unwrap()));

        let html = "<html><head><meta property=\"og:title\" content=\"Campfire\"><meta property=\"og:description\" content=\"Team chat\"><meta name=\"description\" content=\"Fallback\"></head></html>";
        let meta = opengraph::parse_opengraph_meta(html);
        assert_eq!(meta.get("title").map(String::as_str), Some("Campfire"));
        assert_eq!(meta.get("description").map(String::as_str), Some("Team chat"));
    }

    #[tokio::test]
    async fn live_routes_views_turbo_frame_storage_variant_og_and_binary_file() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let app = routes::router();
        let srv = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let (st1, body1) = raw_http(addr, b"GET /page HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n").await;
        assert_eq!(st1, 200);
        let html1 = String::from_utf8(body1).unwrap();
        assert!(html1.starts_with("<main data-layout=\"app\">"), "default layout expected: {html1}");
        assert!(html1.contains("enctype=\"multipart/form-data\""));
        assert!(html1.contains("name=\"_method\" value=\"delete\""));
        assert!(html1.contains("class=\"av\""));
        let expected_blob = active_storage::active_storage_blob_id(SECRET, 77);
        assert!(html1.contains(&format!("blob={expected_blob}")), "missing signed blob id in view: {html1}");
        let expected_sid = rails_crypto::rails_signed_id_for(SECRET, 42, "avatar");
        assert!(html1.contains(&format!("/u/{expected_sid}")), "missing rails_signed_id in view: {html1}");
        let expected_sgid = rails_crypto::rails_signed_global_id(SECRET, "User", 42, "campfire", "attachable");
        assert!(html1.contains(&format!("sgid={expected_sgid}")), "missing rails_signed_global_id in view: {html1}");

        let (st2, body2) = raw_http(addr, b"GET /page HTTP/1.1\r\nHost: localhost\r\nTurbo-Frame: main\r\nConnection: close\r\n\r\n").await;
        assert_eq!(st2, 200);
        let html2 = String::from_utf8(body2).unwrap();
        assert!(html2.starts_with("<turbo-frame-layout>"), "turbo frame layout expected: {html2}");

        let (st3, body3) = raw_http(addr, b"GET /page_no_frame HTTP/1.1\r\nHost: localhost\r\nTurbo-Frame: main\r\nConnection: close\r\n\r\n").await;
        assert_eq!(st3, 200);
        let html3 = String::from_utf8(body3).unwrap();
        assert!(html3.starts_with("<main data-layout=\"app\">"), "frame_layout: false must keep default layout: {html3}");

        let (st_chip, body_chip) = raw_http(addr, b"GET /chip HTTP/1.1\r\nHost: localhost\r\nTurbo-Frame: main\r\nConnection: close\r\n\r\n").await;
        assert_eq!(st_chip, 200);
        assert_eq!(String::from_utf8(body_chip).unwrap(), "<em>ok</em>");

        let (st4, body4) = raw_http(addr, b"GET /storage_roundtrip HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n").await;
        assert_eq!(st4, 200);
        let sj: serde_json::Value = serde_json::from_slice(&body4).unwrap();
        assert_eq!(sj["vid"], 77);
        let key = sj["key"].as_str().unwrap().to_string();
        assert_eq!(key.len(), 28);
        let dpath = sj["dpath"].as_str().unwrap();
        let disk_tok = dpath.strip_prefix("/rails/active_storage/disk/").unwrap().split('/').next().unwrap();
        let vk_req = format!("GET /verify_key/{disk_tok} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
        let (st_vk, body_vk) = raw_http(addr, vk_req.as_bytes()).await;
        assert_eq!(st_vk, 200);
        let vkj: serde_json::Value = serde_json::from_slice(&body_vk).unwrap();
        assert_eq!(vkj["key"].as_str(), Some(key.as_str()));

        let payload = b"hello active storage!";
        let checksum = active_storage::upload_checksum(payload);
        let storage_root = std::env::temp_dir().join(format!("cp5a_disk_store_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&storage_root);
        let form = format!("key={key}&ct=text/plain&size={}&checksum={}", payload.len(), checksum.replace('+', "%2B").replace('/', "%2F").replace('=', "%3D"));
        let du_req = format!("POST /direct_upload_url HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{form}", form.len());
        let (st_du, body_du) = raw_http(addr, du_req.as_bytes()).await;
        assert_eq!(st_du, 200);
        let upload_path = String::from_utf8(body_du).unwrap();
        let root_q = storage_root.to_string_lossy().to_string();

        let mut put_ok = format!("PUT {upload_path}?root={root_q} HTTP/1.1\r\nHost: localhost\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", payload.len()).into_bytes();
        put_ok.extend_from_slice(payload);
        assert_eq!(raw_http(addr, &put_ok).await.0, 204);
        let stored_path = storage_root.join(&key[0..2]).join(&key[2..4]).join(&key);
        assert_eq!(std::fs::read(&stored_path).unwrap(), payload);

        let mut put_bad_tok = format!("PUT /rails/active_storage/disk/bad--00?root={root_q} HTTP/1.1\r\nHost: localhost\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", payload.len()).into_bytes();
        put_bad_tok.extend_from_slice(payload);
        assert_eq!(raw_http(addr, &put_bad_tok).await.0, 404);

        let wrong_md5 = b"WRONG active storage!";
        let mut put_bad_md5 = format!("PUT {upload_path}?root={root_q} HTTP/1.1\r\nHost: localhost\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", wrong_md5.len()).into_bytes();
        put_bad_md5.extend_from_slice(wrong_md5);
        assert_eq!(raw_http(addr, &put_bad_md5).await.0, 422);

        let mut put_bad_ct = format!("PUT {upload_path}?root={root_q} HTTP/1.1\r\nHost: localhost\r\nContent-Type: image/png\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", payload.len()).into_bytes();
        put_bad_ct.extend_from_slice(payload);
        assert_eq!(raw_http(addr, &put_bad_ct).await.0, 422);

        let short_body = b"short";
        let mut put_bad_len = format!("PUT {upload_path}?root={root_q} HTTP/1.1\r\nHost: localhost\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", short_body.len()).into_bytes();
        put_bad_len.extend_from_slice(short_body);
        assert_eq!(raw_http(addr, &put_bad_len).await.0, 422);
        let _ = std::fs::remove_dir_all(&storage_root);

        let vp_req = format!("GET /variant_probe?path=/nonexistent/img.png&root={root_q} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
        let (st_vp, body_vp) = raw_http(addr, vp_req.as_bytes()).await;
        assert_eq!(st_vp, 200);
        let vpj: serde_json::Value = serde_json::from_slice(&body_vp).unwrap();
        assert_eq!(vpj["is_nil"], true);
        assert_eq!(vpj["is_present"], false);
        assert_eq!(vpj["filename"], "");
        assert_eq!(vpj["size"], 0);
        assert_eq!(vpj["stored"], "");

        for bad_url in [
            "http://127.0.0.1/",
            "http://169.254.169.254/latest/meta-data/",
            "http://[::1]/",
            "file:///etc/passwd",
            "https://example.com/photo.png",
        ] {
            let enc = bad_url.replace(':', "%3A").replace('/', "%2F").replace('[', "%5B").replace(']', "%5D");
            let req = format!("GET /og_probe?url={enc} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
            let (st_og, body_og) = raw_http(addr, req.as_bytes()).await;
            assert_eq!(st_og, 200);
            let ogj: serde_json::Value = serde_json::from_slice(&body_og).unwrap();
            assert!(ogj["og"].is_null(), "SSRF/media URL must return null: {bad_url} -> {ogj}");
        }

        let (st_logo, body_logo) = raw_http(addr, b"GET /logo HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n").await;
        assert_eq!(st_logo, 200);
        assert_eq!(body_logo, vec![0x89, 0x50, 0x4E, 0x47, 0xFF, 0x00]);
        srv.abort();
    }
}
"##;
