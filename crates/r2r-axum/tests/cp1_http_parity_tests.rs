//! Live runtime integration oracle tests for Wave CP1 HTTP parity features.

use r2r_axum::{compile, emit_files};
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

fn make_temp_dir(prefix: &str) -> PathBuf {
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let id = SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("r2r_axum_cp1_{prefix}_{}_{}", std::process::id(), id));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn cp1_http_parity_live_runtime_oneshot_oracle() {
    let app_src = r##"
application "cp1_parity_app", version: "0.1.0" do
  set :rust, :none
  use_layer :method_override
  use_layer :format_extension
  use_layer :rack_defaults, security_headers: true, etag: true, vary_accept: true, except: ["/up"]

  partial "messages/card", template: "<article>{{ body }}</article>", locals: { body: :string }
  view :home, template: "<h1>{{ title }}</h1>", locals: { title: :string }

  params :ValidatedQuery do
    field :q, :string, in: :query, min_length: 3, max_length: 16
  end

  params :HeaderAuth do
    field :x_api_key, :string, in: :header, min_length: 4
  end

  params :RoomMsgParams do
    field :id, :string, in: :path, min_length: 1
    field :message_id, :string, in: :path, min_length: 1
  end

  get "/up" do
    render plain: "ok"
  end

  get "/crypto" do
    ok_b64 = urlsafe_decode64("aGVsbG8gdHJheA")
    bad_b64 = urlsafe_decode64("!!!invalid!!!")
    svg = qr_code_svg("https://trax.example/join/1")
    render json: {
      crc: crc32("hello"),
      ok_b64: ok_b64,
      bad_b64: bad_b64,
      svg: svg,
    }
  end

  get "/download-data" do
    send_data("hello-bytes", content_type: "text/plain", disposition: :attachment, filename: "re\"port\r\n.txt")
  end

  get "/download-file" do
    p = params[:path] || ""
    send_file(p, content_type: "text/plain", disposition: :inline, filename: "note.txt", cache_control: "public, max-age=60", etag: "W/\"v1\"")
  end

  get "/items/:id" do
    card = render_to_string(partial: "messages/card", locals: { body: params[:id] })
    respond_to do |f|
      f.turbo_stream do
        render turbo_stream: "<turbo-stream action=\"append\" target=\"list\"><template>#{card}</template></turbo-stream>"
      end
      f.html do
        render partial: "messages/card", locals: { body: params[:id] }, headers: { "X-Total-Count" => "42" }
      end
    end
  end

  get "/strict-stream" do
    respond_to do |f|
      f.turbo_stream do
        render turbo_stream: "<turbo-stream action=\"remove\" target=\"x\"></turbo-stream>"
      end
    end
  end

  get "/not-mod" do
    head :not_modified, headers: { "X-Checked" => "yes" }
  end

  get "/inspect" do
    cleaned = "hello_world_test".replace("_", "-")
    gsubbed = "a.b.c".gsub(".", "/")
    is_frame = turbo_frame_request?
    render json: {
      cleaned: cleaned,
      gsubbed: gsubbed,
      ip: request_ip,
      ua: user_agent,
      base: request_base_url,
      frame: is_frame,
    }
  end

  get "/files/*rest" do
    text(params[:rest])
  end

  get "/rooms/:id/@:message_id" do
    render json: { room: params[:id], msg: params[:message_id] }
  end

  get "/search", params: :ValidatedQuery do
    render json: { q: params[:q] }
  end

  get "/header-auth", params: :HeaderAuth do
    render json: { key: params[:x_api_key] }
  end

  get "/rooms/:id/@:message_id/typed", params: :RoomMsgParams do
    render json: { room: params[:id], msg: params[:message_id] }
  end

  get "/vary-ae" do
    render partial: "messages/card", locals: { body: "gz" }, headers: { "Vary" => "Accept-Encoding" }
  end

  get "/unauth-etag" do
    render partial: "messages/card", locals: { body: "denied" }, status: :unauthorized, headers: { "ETag" => "W/\"secret\"" }
  end
end
"##;
    let ir = compile("cp1_parity_app.rbst", app_src).unwrap();
    let mut files = emit_files(&ir);
    assert!(files.contains_key("Cargo.lock"), "CP1 parity app must pin Cargo.lock");
    assert!(files["Cargo.toml"].contains("\"fs\""), "send_file must enable tokio fs feature");
    assert!(files["src/layers.rs"].contains("pub fn apply_format_extension"));
    assert!(files["src/main.rs"].contains("layers::apply_format_extension(app)"));

    let legacy_prefix = concat!("rr", "ails");
    for (rel, body) in &files {
        if rel.ends_with(".rs") {
            assert!(!body.contains("unsafe "), "unsafe found in {rel}");
            assert!(!body.contains(legacy_prefix), "retired prefix found in {rel}");
        }
    }

    files.get_mut("src/main.rs").unwrap().push_str(CP1_LIVE_TESTS);
    let dir = make_temp_dir("parity_e2e");
    for (rel, content) in &files {
        let full = dir.join(rel);
        if let Some(p) = full.parent() {
            std::fs::create_dir_all(p).unwrap();
        }
        std::fs::write(full, content).unwrap();
    }

    let target_dir = std::env::var_os("CARGO_TARGET_DIR")
        .map(|d| PathBuf::from(d).join("axum_emitted_cp1_parity"))
        .unwrap_or_else(|| std::env::temp_dir().join("r2r_axum_emitted_cp1_parity"));
    let test_out = Command::new("cargo")
        .args(["test", "--locked", "--offline", "--manifest-path"])
        .arg(dir.join("Cargo.toml"))
        .arg("--target-dir")
        .arg(&target_dir)
        .env("RUSTFLAGS", "-Dwarnings")
        .output()
        .expect("cargo test should run");
    assert!(
        test_out.status.success(),
        "CP1 parity emitted crate failed RUSTFLAGS=-Dwarnings cargo test --locked --offline:\nSTDOUT:\n{}\nSTDERR:\n{}",
        String::from_utf8_lossy(&test_out.stdout),
        String::from_utf8_lossy(&test_out.stderr),
    );
    let _ = std::fs::remove_dir_all(&dir);
}

const CP1_LIVE_TESTS: &str = r##"
#[cfg(test)]
mod cp1_e2e {
    use super::*;
    use axum::http::{header, Request, StatusCode};
    use tower::ServiceExt as _;

    fn build_app() -> layers::MethodOverrideService<axum::Router> {
        let app = layers::apply_layers(routes::router());
        let app = layers::apply_format_extension(app);
        layers::apply_outer_layers(app)
    }

    async fn body_text(res: axum::response::Response) -> String {
        let bytes = axum::body::to_bytes(res.into_body(), 1024 * 1024).await.unwrap();
        String::from_utf8(bytes.to_vec()).unwrap()
    }

    #[tokio::test]
    async fn crc32_base64_and_qr_code_svg_runtime_oracle() {
        let req = Request::builder().uri("/crypto").body(axum::body::Body::empty()).unwrap();
        let res = build_app().oneshot(req).await.unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let val: serde_json::Value = serde_json::from_str(&body_text(res).await).unwrap();
        assert_eq!(val["crc"], serde_json::json!(907060870));
        assert_eq!(val["ok_b64"], serde_json::json!("hello trax"));
        assert_eq!(val["bad_b64"], serde_json::json!(""));
        let svg = val["svg"].as_str().unwrap();
        assert!(svg.starts_with("<?xml version=\"1.0\" standalone=\"yes\"?><svg "));
        assert!(svg.contains("viewBox=\"0 0 "));
        assert!(svg.contains("fill=\"black\""));
        assert!(svg.ends_with("</svg>"));
    }

    #[tokio::test]
    async fn send_data_and_send_file_runtime_oracle() {
        let req = Request::builder().uri("/download-data").body(axum::body::Body::empty()).unwrap();
        let res = build_app().oneshot(req).await.unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let disp = res.headers().get(header::CONTENT_DISPOSITION).unwrap().to_str().unwrap().to_string();
        assert_eq!(disp, "attachment; filename=\"report.txt\"");
        assert_eq!(body_text(res).await, "hello-bytes");

        let tmp = std::env::temp_dir().join(format!("cp1_send_file_{}.txt", std::process::id()));
        std::fs::write(&tmp, b"disk-payload").unwrap();
        let uri = format!("/download-file?path={}", tmp.display());
        let res = build_app().oneshot(Request::builder().uri(&uri).body(axum::body::Body::empty()).unwrap()).await.unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        assert_eq!(res.headers().get(header::CACHE_CONTROL).unwrap().to_str().unwrap(), "public, max-age=60");
        assert_eq!(res.headers().get(header::ETAG).unwrap().to_str().unwrap(), "W/\"v1\"");
        assert_eq!(body_text(res).await, "disk-payload");
        let _ = std::fs::remove_file(&tmp);

        let missing_res = build_app().oneshot(Request::builder().uri("/download-file?path=/nonexistent/cp1/missing.txt").body(axum::body::Body::empty()).unwrap()).await.unwrap();
        assert_eq!(missing_res.status(), StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn turbo_stream_format_extension_rack_defaults_and_headers_oracle() {
        let ts_req = Request::builder().uri("/items/5.turbo_stream").body(axum::body::Body::empty()).unwrap();
        let ts_res = build_app().oneshot(ts_req).await.unwrap();
        assert_eq!(ts_res.status(), StatusCode::OK);
        assert_eq!(ts_res.headers().get(header::CONTENT_TYPE).unwrap().to_str().unwrap(), "text/vnd.turbo-stream.html; charset=utf-8");
        assert!(ts_res.headers().get(header::VARY).is_none());
        assert_eq!(ts_res.headers().get("x-frame-options").unwrap().to_str().unwrap(), "SAMEORIGIN");
        let ts_body = body_text(ts_res).await;
        assert!(ts_body.contains("<turbo-stream action=\"append\" target=\"list\"><template><article>5</article></template></turbo-stream>"));

        let html_req = Request::builder().uri("/items/9").header(header::ACCEPT, "text/html").body(axum::body::Body::empty()).unwrap();
        let html_res = build_app().oneshot(html_req).await.unwrap();
        assert_eq!(html_res.status(), StatusCode::OK);
        assert_eq!(html_res.headers().get("x-total-count").unwrap().to_str().unwrap(), "42");
        assert_eq!(html_res.headers().get(header::VARY).unwrap().to_str().unwrap(), "Accept");
        let etag = html_res.headers().get(header::ETAG).unwrap().to_str().unwrap().to_string();
        assert!(etag.starts_with("W/\""));
        assert_eq!(body_text(html_res).await, "<article>9</article>");

        let inm_req = Request::builder().uri("/items/9").header(header::ACCEPT, "text/html").header(header::IF_NONE_MATCH, &etag).body(axum::body::Body::empty()).unwrap();
        let inm_res = build_app().oneshot(inm_req).await.unwrap();
        assert_eq!(inm_res.status(), StatusCode::NOT_MODIFIED);

        let strong_tag = etag.strip_prefix("W/").unwrap();
        let weak_cmp_req = Request::builder().uri("/items/9").header(header::ACCEPT, "text/html").header(header::IF_NONE_MATCH, strong_tag).body(axum::body::Body::empty()).unwrap();
        assert_eq!(build_app().oneshot(weak_cmp_req).await.unwrap().status(), StatusCode::NOT_MODIFIED);

        let inj_req = Request::builder().uri("/search.html&q=injected").body(axum::body::Body::empty()).unwrap();
        assert_eq!(build_app().oneshot(inj_req).await.unwrap().status(), StatusCode::NOT_FOUND);

        let vae_req = Request::builder().uri("/vary-ae").header(header::ACCEPT, "text/html").body(axum::body::Body::empty()).unwrap();
        let vae_res = build_app().oneshot(vae_req).await.unwrap();
        assert_eq!(vae_res.status(), StatusCode::OK);
        let vary_vals: Vec<String> = vae_res.headers().get_all(header::VARY).iter().filter_map(|v| v.to_str().ok()).map(str::to_string).collect();
        assert!(vary_vals.iter().any(|v| v.eq_ignore_ascii_case("Accept")), "expected Vary: Accept alongside Accept-Encoding, got {vary_vals:?}");

        let u401_req = Request::builder().uri("/unauth-etag").header(header::IF_NONE_MATCH, "*").body(axum::body::Body::empty()).unwrap();
        assert_eq!(build_app().oneshot(u401_req).await.unwrap().status(), StatusCode::UNAUTHORIZED);

        let up_req = Request::builder().uri("/up").body(axum::body::Body::empty()).unwrap();
        let up_res = build_app().oneshot(up_req).await.unwrap();
        assert_eq!(up_res.status(), StatusCode::OK);
        assert!(up_res.headers().get("x-frame-options").is_none());
        assert!(up_res.headers().get(header::ETAG).is_none());

        let unacc_req = Request::builder().uri("/strict-stream").header(header::ACCEPT, "text/html").body(axum::body::Body::empty()).unwrap();
        let unacc_res = build_app().oneshot(unacc_req).await.unwrap();
        assert_eq!(unacc_res.status(), StatusCode::NOT_ACCEPTABLE);

        let nm_req = Request::builder().uri("/not-mod").body(axum::body::Body::empty()).unwrap();
        let nm_res = build_app().oneshot(nm_req).await.unwrap();
        assert_eq!(nm_res.status(), StatusCode::NOT_MODIFIED);
        assert_eq!(nm_res.headers().get("x-checked").unwrap().to_str().unwrap(), "yes");
    }

    #[tokio::test]
    async fn request_builtins_routes_and_params_validation_oracle() {
        let ins_req = Request::builder()
            .uri("/inspect")
            .header("x-forwarded-for", "203.0.113.7, 10.0.0.1")
            .header("x-forwarded-proto", "https")
            .header(header::HOST, "chat.trax.test")
            .header(header::USER_AGENT, "TraxAgent/1.0")
            .header("turbo-frame", "main")
            .body(axum::body::Body::empty())
            .unwrap();
        let ins_res = build_app().oneshot(ins_req).await.unwrap();
        assert_eq!(ins_res.status(), StatusCode::OK);
        let v: serde_json::Value = serde_json::from_str(&body_text(ins_res).await).unwrap();
        assert_eq!(v["cleaned"], "hello-world-test");
        assert_eq!(v["gsubbed"], "a/b/c");
        assert_eq!(v["ip"], "203.0.113.7");
        assert_eq!(v["ua"], "TraxAgent/1.0");
        assert_eq!(v["base"], "https://chat.trax.test");
        assert_eq!(v["frame"], serde_json::json!(true));

        let wild_res = build_app().oneshot(Request::builder().uri("/files/a/b/c.txt").body(axum::body::Body::empty()).unwrap()).await.unwrap();
        assert_eq!(wild_res.status(), StatusCode::OK);
        assert_eq!(body_text(wild_res).await, "a/b/c.txt");

        let pref_res = build_app().oneshot(Request::builder().uri("/rooms/7/@99").body(axum::body::Body::empty()).unwrap()).await.unwrap();
        assert_eq!(pref_res.status(), StatusCode::OK);
        let pv: serde_json::Value = serde_json::from_str(&body_text(pref_res).await).unwrap();
        assert_eq!(pv["room"], "7");
        assert_eq!(pv["msg"], "99");

        let typed_pref = build_app().oneshot(Request::builder().uri("/rooms/7/@99/typed").body(axum::body::Body::empty()).unwrap()).await.unwrap();
        assert_eq!(typed_pref.status(), StatusCode::OK);
        let tpv: serde_json::Value = serde_json::from_str(&body_text(typed_pref).await).unwrap();
        assert_eq!(tpv["room"], "7");
        assert_eq!(tpv["msg"], "99");

        let bad_q = build_app().oneshot(Request::builder().uri("/search?q=ab").body(axum::body::Body::empty()).unwrap()).await.unwrap();
        assert_eq!(bad_q.status(), StatusCode::UNPROCESSABLE_ENTITY);
        let ok_q = build_app().oneshot(Request::builder().uri("/search?q=hello").body(axum::body::Body::empty()).unwrap()).await.unwrap();
        assert_eq!(ok_q.status(), StatusCode::OK);
        assert!(body_text(ok_q).await.contains("hello"));

        let missing_h = build_app().oneshot(Request::builder().uri("/header-auth").body(axum::body::Body::empty()).unwrap()).await.unwrap();
        assert_eq!(missing_h.status(), StatusCode::BAD_REQUEST);
        let short_h = build_app().oneshot(Request::builder().uri("/header-auth").header("x-api-key", "ab").body(axum::body::Body::empty()).unwrap()).await.unwrap();
        assert_eq!(short_h.status(), StatusCode::UNPROCESSABLE_ENTITY);
        let ok_h = build_app().oneshot(Request::builder().uri("/header-auth").header("x-api-key", "secret123").body(axum::body::Body::empty()).unwrap()).await.unwrap();
        assert_eq!(ok_h.status(), StatusCode::OK);
        assert!(body_text(ok_h).await.contains("secret123"));
    }
}
"##;
