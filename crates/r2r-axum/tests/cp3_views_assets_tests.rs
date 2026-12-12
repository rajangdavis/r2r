//! Compile-time diagnostic and live `RUSTFLAGS=-Dwarnings --locked --offline` runtime oracle tests for Wave CP3.

use r2r_axum::{compile, emit_files};
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

fn make_temp_dir(prefix: &str) -> PathBuf {
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let id = SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("r2r_axum_cp3_{prefix}_{}_{}", std::process::id(), id));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn sanitizer_rejects_forbidden_tags_and_attributes() {
    for bad_tag in ["script", "svg", "iframe", "style", "object", "form"] {
        let src = format!(r#"
application "bad_tag_app" do
  sanitizer :body, tags: ["p", "{bad_tag}"], attributes: ["class"]
end
"#);
        let err = compile("app.rbst", &src).expect_err(&format!("tag `{bad_tag}` must be rejected"));
        assert!(err.to_string().contains("E-SANITIZER"), "expected E-SANITIZER for tag {bad_tag}, got: {err}");
    }

    for bad_attr in ["onclick", "onerror", "ONLOAD", "style", "srcdoc", "formaction", "xmlns"] {
        let src = format!(r#"
application "bad_attr_app" do
  sanitizer :body, tags: ["p", "a"], attributes: ["href", "{bad_attr}"]
end
"#);
        let err = compile("app.rbst", &src).expect_err(&format!("attr `{bad_attr}` must be rejected"));
        assert!(err.to_string().contains("E-SANITIZER"), "expected E-SANITIZER for attr {bad_attr}, got: {err}");
    }
}

#[test]
fn sanitizer_rejects_unknown_profile_and_unknown_partial() {
    let unknown_profile_src = r#"
application "unknown_prof" do
  view :show, template: "{{ body | sanitize :missing }}", locals: { body: :string }
end
"#;
    let err = compile("app.rbst", unknown_profile_src).expect_err("unknown sanitizer profile must fail");
    assert!(err.to_string().contains("E-SANITIZER"), "got: {err}");

    let unknown_sound_src = r#"
application "unknown_sound" do
  sanitizer :plain, tags: ["p"], attributes: []
  view :show, template: "{% if body | sound :plain %}yes{% endif %}", locals: { body: :string }
end
"#;
    let err = compile("app.rbst", unknown_sound_src).expect_err("sound filter without sounds must fail");
    assert!(err.to_string().contains("E-SANITIZER"), "got: {err}");

    let unknown_partial_src = r#"
application "unknown_partial" do
  sanitizer :body, tags: ["p"], attributes: [], attachments: { "application/vnd.campfire.mention" => :nope }
end
"#;
    let err = compile("app.rbst", unknown_partial_src).expect_err("unknown attachment partial must fail");
    assert!(err.to_string().contains("E-SANITIZER"), "got: {err}");

    let unknown_route_profile = r#"
application "unknown_route_prof" do
  post "/clean" do
    render json: { html: sanitize_html(params[:body], :missing) }
  end
end
"#;
    let err = compile("app.rbst", unknown_route_profile).expect_err("unknown route sanitize_html profile must fail");
    assert!(err.to_string().contains("E-SANITIZER"), "got: {err}");
}

#[test]
fn plain_app_without_sanitizers_has_zero_sanitizer_dep_bloat() {
    let src = r#"
application "plain_views_app", version: "0.1.0" do
  set :rust, :none
  view :home, template: "<h1>{{ title }}</h1>", locals: { title: :string }
  get "/" do
    render :home, locals: { title: "hello" }
  end
end
"#;
    let ir = compile("app.rbst", src).expect("plain app must compile");
    let files = emit_files(&ir);
    assert!(!files.contains_key("src/sanitizer.rs"), "plain app must not emit src/sanitizer.rs");
    let cargo_toml = &files["Cargo.toml"];
    assert!(!cargo_toml.contains("ammonia"), "plain app must not depend on ammonia: {cargo_toml}");
    assert!(!cargo_toml.contains("scraper"), "plain app must not depend on scraper: {cargo_toml}");
    assert!(!cargo_toml.contains("regex"), "plain app must not depend on regex: {cargo_toml}");
}

#[test]
fn importmap_rejects_path_traversal_and_absolute_paths() {
    for bad_to in ["../secret.js", "/etc/passwd", r#"a\\b.js"#, ""] {
        let src = format!(r#"
application "bad_imap" do
  importmap do
    pin "bad", to: "{bad_to}"
  end
end
"#);
        let err = compile("app.rbst", &src).expect_err(&format!("importmap to `{bad_to}` must fail"));
        assert!(err.to_string().contains("E-IMPORTMAP"), "expected E-IMPORTMAP for `{bad_to}`, got: {err}");
    }
}

#[test]
fn cp3_views_assets_sanitizer_live_oneshot_oracle() {
    let app_dir = make_temp_dir("app_src");
    let pub_dir = app_dir.join("public");
    std::fs::create_dir_all(pub_dir.join("icons")).unwrap();
    std::fs::create_dir_all(pub_dir.join("controllers")).unwrap();
    std::fs::create_dir_all(pub_dir.join("sounds")).unwrap();
    std::fs::create_dir_all(app_dir.join("config")).unwrap();

    std::fs::write(pub_dir.join("icons/logo.svg"), b"<svg xmlns=\"http://www.w3.org/2000/svg\"><circle r=\"4\"/></svg>").unwrap();
    std::fs::write(pub_dir.join("application.css"), b".logo { background: url(\"icons/logo.svg\"); }\n").unwrap();
    std::fs::write(pub_dir.join("application.js"), b"export const boot = () => 1;\n").unwrap();
    std::fs::write(pub_dir.join("controllers/chat.js"), b"export default class Chat {}\n").unwrap();
    std::fs::write(pub_dir.join("bell.mp3"), b"ID3-bell").unwrap();
    std::fs::write(pub_dir.join("56k.mp3"), b"ID3-56k").unwrap();
    std::fs::write(pub_dir.join("sounds/56k.webp"), b"RIFF-webp").unwrap();

    let app_src = r##"
application "cp3_views_app", version: "0.1.0" do
  set :rust, :none
  use_layer :method_override

  static "/assets", dir: "public", digest: true, max_age: 3600

  importmap do
    pin "application", to: "application.js"
    pin "controllers/chat", to: "controllers/chat.js"
  end

  partial "og_embed", template: "<a class=\"og-card\" href=\"{{ href }}\">{% if has_image %}<img src=\"{{ image }}\">{% endif %}<strong>{{ title }}</strong><span>{{ description }}</span></a>", locals: { href: :string, image: :string, title: :string, description: :string, has_image: :string }
  partial "user_mention", template: "<span class=\"mention\" data-id=\"{{ id }}\">@{{ name }} ({{ title }})</span>", locals: { id: :string, name: :string, title: :string }
  partial "sound_text", template: "<span class=\"sound-text\" data-url=\"{{ url }}\">{{ text }}</span>", locals: { url: :string, text: :string }
  partial "sound_image", template: "<span class=\"sound-img\" data-url=\"{{ url }}\"><img src=\"{{ src }}\" width=\"{{ width }}\" height=\"{{ height }}\"></span>", locals: { url: :string, src: :string, width: :string, height: :string }

  sanitizer :message_body,
    tags: %w[p br strong em a code pre table tbody tr td span img],
    attributes: %w[href src class width height target data-id data-url],
    link_rel: false,
    autolink_target: "_blank",
    attachments: {
      "application/vnd.actiontext.opengraph-embed" => "og_embed",
      "application/vnd.campfire.mention" => "user_mention"
    },
    sound_partials: { text: "sound_text", image: "sound_image" },
    sounds: {
      "bell" => "🔔",
      "56k" => ["sounds/56k.webp", 79, 33]
    }

  view :assets_page,
    template: "{{ importmap_tags }}{{ image_tag \"icons/logo.svg\", width: 24, height: 24, aria: { hidden: \"true\" }, data: { controller: \"logo\" } }}{% for item in items %}[{{ loop.index }}:{% if loop.first %}F{% endif %}{% if loop.last %}L{% endif %}:{{ ../prefix }}-{{ item }}]{% endfor %}",
    locals: { prefix: :string, items: :string }

  view :message_page,
    template: "<div class=\"sanitized\">{{ body | sanitize :message_body, host: base_url, mentions: mentions }}</div><lexxy-editor {{ body | editable :message_body, host: base_url, mentions: mentions }}></lexxy-editor><div class=\"flags\">{% if body | sound :message_body %}IS_SOUND{% else %}NOT_SOUND{% endif %}|{% if body | all_emoji %}ALL_EMOJI{% else %}NOT_EMOJI{% endif %}</div>",
    locals: { body: :string, base_url: :string, mentions: :string }

  get "/page" do
    render :assets_page, locals: { prefix: "room", items: "alpha\nbeta\ngamma" }
  end

  post "/message" do
    render :message_page, locals: { body: params[:body], base_url: params[:base_url], mentions: params[:mentions] }
  end

  post "/helpers" do
    raw = params[:body]
    render json: {
      action_text: action_text_html(raw),
      plain: plain_text(raw),
      default_san: sanitize_html(raw),
      profile_san: sanitize_html(raw, :message_body)
    }
  end
end
"##;

    let cfg_path = app_dir.join("config/application.rbst");
    std::fs::write(&cfg_path, app_src).unwrap();
    let ir = compile(cfg_path.to_str().unwrap(), app_src).expect("CP3 app must compile");
    assert!(ir.html.options.use_external_sanitizer);
    assert_eq!(ir.html.options.importmap_pins.len(), 2);
    assert!(ir.static_assets.iter().all(|a| a.etag.starts_with('"') && a.etag.ends_with('"') && a.etag.len() == 18));

    let mut files = emit_files(&ir);
    assert!(files.contains_key("Cargo.lock"), "CP3 app must pin Cargo.lock");
    assert!(files.contains_key("src/sanitizer.rs"), "CP3 app must emit src/sanitizer.rs");
    let cargo_toml = &files["Cargo.toml"];
    assert!(cargo_toml.contains("ammonia = \"4\""), "missing ammonia dep");
    assert!(cargo_toml.contains("scraper = { version = \"0.20\", features = [\"deterministic\"] }"), "missing scraper dep");
    assert!(cargo_toml.contains("regex = \"1\""), "missing regex dep");
    assert!(cargo_toml.contains("base64 = \"0.22\""), "missing base64 dep");

    let legacy_a = concat!("rr", "ails");
    let legacy_b = concat!("axum_", "dsl");
    for (rel, body) in &files {
        if rel.ends_with(".rs") {
            assert!(!body.contains("unsafe "), "unsafe found in {rel}");
            assert!(!body.contains(legacy_a), "retired name found in {rel}");
            assert!(!body.contains(legacy_b), "retired name found in {rel}");
        }
    }

    let css_entry = ir.static_assets.iter().find(|a| a.url_rel.starts_with("application-") && a.url_rel.ends_with(".css")).unwrap();
    let svg_entry = ir.static_assets.iter().find(|a| a.url_rel.starts_with("icons/logo-") && a.url_rel.ends_with(".svg")).unwrap();
    let js_entry = ir.static_assets.iter().find(|a| a.url_rel.starts_with("application-") && a.url_rel.ends_with(".js")).unwrap();
    let bell_entry = ir.static_assets.iter().find(|a| a.url_rel.starts_with("bell-") && a.url_rel.ends_with(".mp3")).unwrap();
    let img_sound_entry = ir.static_assets.iter().find(|a| a.url_rel.starts_with("sounds/56k-") && a.url_rel.ends_with(".webp")).unwrap();

    let live_tests = CP3_LIVE_TESTS
        .replace("__CSS_URL__", &format!("/assets/{}", css_entry.url_rel))
        .replace("__CSS_ETAG__", &serde_json::to_string(&css_entry.etag).unwrap())
        .replace("__SVG_URL__", &format!("/assets/{}", svg_entry.url_rel))
        .replace("__SVG_DISK__", &svg_entry.disk_rel)
        .replace("__SVG_ETAG__", &serde_json::to_string(&svg_entry.etag).unwrap())
        .replace("__JS_URL__", &format!("/assets/{}", js_entry.url_rel))
        .replace("__BELL_URL__", &format!("/assets/{}", bell_entry.url_rel))
        .replace("__IMG_SOUND_URL__", &format!("/assets/{}", img_sound_entry.url_rel));

    files.get_mut("src/main.rs").unwrap().push_str(&live_tests);

    let out_dir = make_temp_dir("emitted_crate");
    for (rel, content) in &files {
        let full = out_dir.join(rel);
        if let Some(p) = full.parent() {
            std::fs::create_dir_all(p).unwrap();
        }
        std::fs::write(full, content).unwrap();
    }
    for (rel, bytes) in &ir.emitted_binaries {
        let full = out_dir.join(rel);
        if let Some(p) = full.parent() {
            std::fs::create_dir_all(p).unwrap();
        }
        std::fs::write(full, bytes).unwrap();
    }

    let target_dir = std::env::var_os("CARGO_TARGET_DIR")
        .map(|d| PathBuf::from(d).join("axum_emitted_cp3_views"))
        .unwrap_or_else(|| std::env::temp_dir().join("r2r_axum_emitted_cp3_views"));
    let test_out = Command::new("cargo")
        .current_dir(&out_dir)
        .args(["test", "--locked", "--offline", "--manifest-path"])
        .arg(out_dir.join("Cargo.toml"))
        .arg("--target-dir")
        .arg(&target_dir)
        .env("RUSTFLAGS", "-Dwarnings")
        .output()
        .expect("cargo test should run");
    assert!(
        test_out.status.success(),
        "CP3 emitted crate failed RUSTFLAGS=-Dwarnings cargo test --locked --offline:\nSTDOUT:\n{}\nSTDERR:\n{}",
        String::from_utf8_lossy(&test_out.stdout),
        String::from_utf8_lossy(&test_out.stderr),
    );
    let _ = std::fs::remove_dir_all(&app_dir);
    let _ = std::fs::remove_dir_all(&out_dir);
}

const CP3_LIVE_TESTS: &str = r##"
#[cfg(test)]
mod cp3_e2e {
    use super::*;
    use axum::http::{header, Method, Request, StatusCode};
    use tower::ServiceExt as _;

    async fn body_text(res: axum::response::Response) -> String {
        let bytes = axum::body::to_bytes(res.into_body(), 1024 * 1024).await.unwrap();
        String::from_utf8(bytes.to_vec()).unwrap()
    }

    fn pct_encode(s: &str) -> String {
        let mut out = String::with_capacity(s.len() * 2);
        for b in s.bytes() {
            if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
                out.push(b as char);
            } else {
                out.push_str(&format!("%{:02X}", b));
            }
        }
        out
    }

    fn form_post(uri: &str, pairs: &[(&str, &str)]) -> Request<axum::body::Body> {
        let body = pairs
            .iter()
            .map(|(k, v)| format!("{}={}", pct_encode(k), pct_encode(v)))
            .collect::<Vec<_>>()
            .join("&");
        Request::builder()
            .method(Method::POST)
            .uri(uri)
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(axum::body::Body::from(body))
            .unwrap()
    }

    #[tokio::test]
    async fn propshaft_etag_and_304_oracle() {
        let app = routes::router();
        let res = app.clone().oneshot(Request::builder().uri("__CSS_URL__").body(axum::body::Body::empty()).unwrap()).await.unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        assert_eq!(res.headers().get(header::ETAG).unwrap().to_str().unwrap(), __CSS_ETAG__);
        assert_eq!(res.headers().get(header::CACHE_CONTROL).unwrap().to_str().unwrap(), "public, max-age=3600, immutable");
        let css = body_text(res).await;
        assert!(css.contains("__SVG_URL__"), "Propshaft must rewrite CSS url() to digested SVG: {css}");

        let res304 = app.clone().oneshot(
            Request::builder().uri("__CSS_URL__").header(header::IF_NONE_MATCH, __CSS_ETAG__).body(axum::body::Body::empty()).unwrap()
        ).await.unwrap();
        assert_eq!(res304.status(), StatusCode::NOT_MODIFIED);
        assert_eq!(res304.headers().get(header::ETAG).unwrap().to_str().unwrap(), __CSS_ETAG__);
        assert_eq!(res304.headers().get(header::CACHE_CONTROL).unwrap().to_str().unwrap(), "public, max-age=3600, immutable");
        assert!(body_text(res304).await.is_empty());

        let weak_multi = format!("\"other\", W/{}", __CSS_ETAG__);
        let res_weak = app.clone().oneshot(
            Request::builder().uri("__CSS_URL__").header(header::IF_NONE_MATCH, weak_multi).body(axum::body::Body::empty()).unwrap()
        ).await.unwrap();
        assert_eq!(res_weak.status(), StatusCode::NOT_MODIFIED);

        let res_miss = app.clone().oneshot(
            Request::builder().uri("__CSS_URL__").header(header::IF_NONE_MATCH, "\"deadbeef\"").body(axum::body::Body::empty()).unwrap()
        ).await.unwrap();
        assert_eq!(res_miss.status(), StatusCode::OK);

        let _ = std::fs::remove_file("__SVG_DISK__");
        let res_nodisk = app.clone().oneshot(
            Request::builder().uri("__SVG_URL__").header(header::IF_NONE_MATCH, __SVG_ETAG__).body(axum::body::Body::empty()).unwrap()
        ).await.unwrap();
        assert_eq!(res_nodisk.status(), StatusCode::NOT_FOUND);

        let res_star_nodisk = app.oneshot(
            Request::builder().uri("__SVG_URL__").header(header::IF_NONE_MATCH, "*").body(axum::body::Body::empty()).unwrap()
        ).await.unwrap();
        assert_eq!(res_star_nodisk.status(), StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn views_importmap_image_tag_loops_and_parent_scope_oracle() {
        let res = routes::router().oneshot(Request::builder().uri("/page").body(axum::body::Body::empty()).unwrap()).await.unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let html = body_text(res).await;
        assert!(html.contains("<script type=\"importmap\""), "missing importmap tag: {html}");
        assert!(html.contains("\"application\":\"__JS_URL__\""), "missing digested application pin: {html}");
        assert!(html.contains("<img src=\"__SVG_URL__\" width=\"24\" height=\"24\" aria-hidden=\"true\" data-controller=\"logo\">"), "image_tag mismatch: {html}");
        assert!(html.contains("[1:F:room-alpha][2::room-beta][3:L:room-gamma]"), "loop/parent scope mismatch: {html}");
    }

    #[tokio::test]
    async fn sanitizer_attachments_sounds_editable_emoji_and_helpers_oracle() {
        let app = routes::router();
        let xss = "<script>alert(1)</script><p class=\"msg\" onclick=\"evil()\"><a href=\"javascript:alert(2)\">bad</a></p><figure class=\"lexxy-table\"><table><tbody><tr><td>cell</td></tr></tbody></table></figure><p>visit https://example.com today</p>";
        let res = app.clone().oneshot(form_post("/message", &[("body", xss), ("base_url", "https://chat.local"), ("mentions", "[]")])).await.unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let html = body_text(res).await;
        let san = html.split("<lexxy-editor").next().unwrap_or("");
        assert!(!san.contains("<script>"), "script leaked: {san}");
        assert!(!san.contains("onclick="), "onclick leaked: {san}");
        assert!(!san.contains("javascript:"), "javascript href leaked: {san}");
        assert!(!san.contains("<figure"), "figure wrapper not unwrapped: {san}");
        assert!(san.contains("<table><tbody><tr><td>cell</td></tr></tbody></table>"), "table missing: {san}");
        assert!(san.contains("class=\"msg\""), "class attr lost: {san}");
        assert!(san.contains("<a target=\"_blank\" href=\"https://example.com\">https://example.com</a>"), "autolink missing: {san}");
        assert!(html.contains("NOT_SOUND|NOT_EMOJI"), "flags mismatch: {html}");

        let res_bell = app.clone().oneshot(form_post("/message", &[("body", "<p>/play bell</p>"), ("base_url", "https://chat.local"), ("mentions", "[]")])).await.unwrap();
        let bell_html = body_text(res_bell).await;
        assert!(bell_html.contains("class=\"sound-text\" data-url=\"__BELL_URL__\">🔔</span>"), "text sound missing: {bell_html}");
        assert!(bell_html.contains("IS_SOUND|NOT_EMOJI"), "bell sound flag mismatch: {bell_html}");

        let res_img = app.clone().oneshot(form_post("/message", &[("body", "/play 56k"), ("base_url", "https://chat.local"), ("mentions", "[]")])).await.unwrap();
        let img_html = body_text(res_img).await;
        assert!(img_html.contains("src=\"__IMG_SOUND_URL__\" width=\"79\" height=\"33\""), "image sound missing: {img_html}");

        use ::base64::Engine;
        let sgid = ::base64::engine::general_purpose::STANDARD_NO_PAD.encode("gid://campfire/User/7");
        let att_body = format!(
            "<p>Hi <action-text-attachment content-type=\"application/vnd.campfire.mention\" sgid=\"{sgid}\"></action-text-attachment> <action-text-attachment content-type=\"application/vnd.actiontext.opengraph-embed\" href=\"https://example.org/post\" url=\"https://cdn.example.org/pic.png\" filename=\"Great Post\" caption=\"Short desc\"></action-text-attachment></p>"
        );
        let mentions = r#"[{"id":7,"name":"Alice","title":"Alice Smith","version":"v1"}]"#;
        let res_att = app.clone().oneshot(form_post("/message", &[("body", &att_body), ("base_url", "https://chat.local"), ("mentions", mentions)])).await.unwrap();
        let att_html = body_text(res_att).await;
        assert!(att_html.contains("<span class=\"mention\" data-id=\"7\">@Alice (Alice Smith)</span>"), "mention partial missing: {att_html}");
        assert!(att_html.contains("<a class=\"og-card\" href=\"https://example.org/post\"><img src=\"https://cdn.example.org/pic.png\"><strong>Great Post</strong><span>Short desc</span></a>"), "og partial missing: {att_html}");
        assert!(att_html.contains("<lexxy-editor value=\""), "editable value attribute missing: {att_html}");
        assert!(att_html.contains("application/vnd.campfire.mention"), "editable mention attachment missing: {att_html}");

        let autolink_edges = concat!(
            "<p><code>https://inside.code.example</code> <pre>user@inside.pre.example</pre> ",
            "<a href=\"https://keep.example\">https://keep.example</a> ",
            "javascript:alert(1) data:text/html,hi ",
            "https://user@example.com/path &lt;https://wrapped.example&gt;</p>"
        );
        let res_auto = app.clone().oneshot(form_post("/message", &[("body", autolink_edges), ("base_url", "https://chat.local"), ("mentions", "[]")])).await.unwrap();
        let auto_html = body_text(res_auto).await;
        let auto_san = auto_html.split("<lexxy-editor").next().unwrap_or("");
        assert!(auto_san.contains("<code>https://inside.code.example</code>"), "autolink must skip <code>: {auto_san}");
        assert!(auto_san.contains("<pre>user@inside.pre.example</pre>"), "autolink must skip <pre>: {auto_san}");
        assert!(auto_san.contains("<a href=\"https://keep.example\">https://keep.example</a>"), "autolink must skip <a>: {auto_san}");
        assert!(!auto_san.contains("href=\"javascript:"), "autolink must never link javascript: {auto_san}");
        assert!(!auto_san.contains("href=\"data:"), "autolink must never link data: {auto_san}");
        assert!(!auto_san.contains("mailto:user@example.com"), "URL with userinfo must not split into mailto: {auto_san}");
        assert!(auto_san.contains("<a target=\"_blank\" href=\"https://user@example.com/path\">https://user@example.com/path</a>"), "URL with userinfo missing: {auto_san}");
        assert!(auto_san.contains("&lt;<a target=\"_blank\" href=\"https://wrapped.example\">https://wrapped.example</a>&gt;"), "wrapped URL trailing &gt; mishandled: {auto_san}");

        let evil_og = "<p><action-text-attachment content-type=\"application/vnd.actiontext.opengraph-embed\" href=\"javascript:alert(1)\" url=\"data:image/svg+xml,<svg/>\" filename=\"Evil\" caption=\"Bad\"></action-text-attachment></p>";
        let res_evil_og = app.clone().oneshot(form_post("/message", &[("body", evil_og), ("base_url", "https://chat.local"), ("mentions", "[]")])).await.unwrap();
        let evil_og_html = body_text(res_evil_og).await;
        let evil_og_san = evil_og_html.split("<lexxy-editor").next().unwrap_or("");
        assert!(!evil_og_san.contains("javascript:"), "evil og href leaked: {evil_og_san}");
        assert!(!evil_og_san.contains("data:image"), "evil og image leaked: {evil_og_san}");

        let res_emoji = app.clone().oneshot(form_post("/message", &[("body", "<p>🎉🔥</p>"), ("base_url", ""), ("mentions", "[]")])).await.unwrap();
        assert!(body_text(res_emoji).await.contains("NOT_SOUND|ALL_EMOJI"));

        let res_mix = app.clone().oneshot(form_post("/message", &[("body", "<p>hello 🎉</p>"), ("base_url", ""), ("mentions", "[]")])).await.unwrap();
        assert!(body_text(res_mix).await.contains("NOT_SOUND|NOT_EMOJI"));

        let res_h = app.oneshot(form_post("/helpers", &[("body", "  <p>Hello &amp; <b>world</b>  ")])).await.unwrap();
        assert_eq!(res_h.status(), StatusCode::OK);
        let v: serde_json::Value = serde_json::from_str(&body_text(res_h).await).unwrap();
        assert_eq!(v["action_text"], serde_json::json!("<p>Hello &amp; <b>world</b></p>"));
        assert_eq!(v["plain"], serde_json::json!("Hello & world"));
        assert_eq!(v["default_san"], serde_json::json!("  <p>Hello &amp; <b>world</b>  </p>"));
        assert_eq!(v["profile_san"], serde_json::json!("  <p>Hello &amp; world  </p>"));
    }
}
"##;
