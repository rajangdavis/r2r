use crate::common::{run_cargo_offline_first, shared_emitted_target_dir};
use r2r_axum::{compile, emit};
use std::fs;

fn write_v0_bindings_dir(dir: &std::path::Path) {
    let bdir = dir.join("bindings");
    fs::create_dir_all(&bdir).unwrap();

    fs::write(
        bdir.join("sanitizer.rbst"),
        r#"module Sanitizer
  crate "ammonia", "4.2"

  sig { params(html: String).returns(String) }
  rust "ammonia::clean(html)"
  def self.clean(html); end

  example :clean, "<script>alert(1)</script><b>safe</b>", expect: "<b>safe</b>"
end
"#,
    ).unwrap();

    fs::write(
        bdir.join("onebox_rt.rs"),
        r#"use ipnet::IpNet;
use scraper::{Html, Selector};
use std::net::IpAddr;

pub fn is_blocked_ip(host: &str) -> bool {
    let Ok(ip) = host.parse::<IpAddr>() else { return false; };
    let cidrs = ["10.0.0.0/8", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12", "192.168.0.0/16", "::1/128"];
    cidrs.iter().filter_map(|c| c.parse::<IpNet>().ok()).any(|net| net.contains(&ip))
}

pub fn extract(host: &str, html: &str) -> Result<super::LinkCard, String> {
    if is_blocked_ip(host) {
        return Err(format!("ssrf blocked host: {host}"));
    }
    let doc = Html::parse_document(html);
    let title_sel = Selector::parse("title").map_err(|e| format!("{e:?}"))?;
    let og_img_sel = Selector::parse("meta[property='og:image']").map_err(|e| format!("{e:?}"))?;
    let title = doc
        .select(&title_sel)
        .next()
        .map(|el| el.text().collect::<String>().trim().to_string())
        .unwrap_or_default();
    let image_url = doc
        .select(&og_img_sel)
        .next()
        .and_then(|el| el.value().attr("content"))
        .map(str::to_string);
    Ok(super::LinkCard { title, image_url })
}
"#,
    ).unwrap();

    fs::write(
        bdir.join("onebox.rbst"),
        r#"module Onebox
  crate "scraper", "0.20", features: ["deterministic"]
  crate "ipnet", "2.12"
  rust_file "onebox_rt.rs", as: :onebox_rt

  record :LinkCard do
    field :title, String
    field :image_url, T.nilable(String)
  end

  sig { params(host: String, html: String).returns(T::Result[LinkCard]) }
  rust "onebox_rt::extract(host, html)"
  def self.extract(host, html); end
end
"#,
    ).unwrap();

    fs::write(
        bdir.join("gzip_rt.rs"),
        r#"use flate2::read::GzDecoder;
use flate2::write::GzEncoder;
use flate2::Compression;
use std::io::{Read, Write};

pub fn compress(data: &[u8]) -> Result<Vec<u8>, String> {
    let mut enc = GzEncoder::new(Vec::new(), Compression::fast());
    enc.write_all(data).map_err(|e| e.to_string())?;
    enc.finish().map_err(|e| e.to_string())
}

pub fn decompress(data: &[u8]) -> Result<Vec<u8>, String> {
    let mut dec = GzDecoder::new(data);
    let mut out = Vec::new();
    dec.read_to_end(&mut out).map_err(|e| e.to_string())?;
    Ok(out)
}
"#,
    ).unwrap();

    fs::write(
        bdir.join("gzip.rbst"),
        r#"module Gzip
  crate "flate2", "1.1", default_features: false, features: ["zlib-rs", "runtime_detection"]
  rust_file "gzip_rt.rs", as: :gzip_rt

  sig { params(data: Bytes).returns(Bytes) }
  rust "gzip_rt::compress(data)", fallible: true
  def self.compress(data); end

  sig { params(data: Bytes).returns(Bytes) }
  rust "gzip_rt::decompress(data)", fallible: true
  def self.decompress(data); end
end
"#,
    ).unwrap();

    fs::write(
        bdir.join("http.rbst"),
        r#"module Http
  crate "reqwest", "0.12", default_features: false, features: ["rustls-tls-native-roots"]
  state :client, type_rust: "reqwest::Client", init: "reqwest::Client::builder().pool_max_idle_per_host(8).build().map_err(|e| e.to_string())?"

  sig { params(url: String).returns(String) }
  rust "async { client.get(url).send().await.map_err(|e| e.to_string())?.text().await.map_err(|e| e.to_string()) }.await", async: true, fallible: true
  def self.get(url); end
end
"#,
    ).unwrap();

    fs::write(
        bdir.join("webhook_hmac_rt.rs"),
        r#"use hmac::{Hmac, Mac};
use sha2::Sha256;
use subtle::ConstantTimeEq;

type HmacSha256 = Hmac<Sha256>;

pub fn sign_hex(secret: &str, payload: &[u8]) -> String {
    let mut mac = HmacSha256::new_from_slice(secret.as_bytes()).expect("hmac key");
    mac.update(payload);
    hex::encode(mac.finalize().into_bytes())
}

pub fn verify(secret: &str, payload: &[u8], sig_hex: &str) -> bool {
    let Ok(provided) = hex::decode(sig_hex) else { return false; };
    let mut mac = HmacSha256::new_from_slice(secret.as_bytes()).expect("hmac key");
    mac.update(payload);
    let expected = mac.finalize().into_bytes();
    expected.as_slice().ct_eq(provided.as_slice()).into()
}
"#,
    ).unwrap();

    fs::write(
        bdir.join("webhook_hmac.rbst"),
        r#"module WebhookHmac
  crate "hmac", "0.12"
  crate "sha2", "0.10"
  crate "subtle", "2.6"
  crate "hex", "0.4"
  rust_file "webhook_hmac_rt.rs", as: :webhook_hmac_rt

  sig { params(secret: String, payload: Bytes).returns(String) }
  rust "webhook_hmac_rt::sign_hex(secret, payload)"
  def self.sign_hex(secret, payload); end

  sig { params(secret: String, payload: Bytes, sig_hex: String).returns(T::Boolean) }
  rust "webhook_hmac_rt::verify(secret, payload, sig_hex)"
  def self.verify(secret, payload, sig_hex); end
end
"#,
    ).unwrap();
}

#[test]
fn stage_v0_all_five_vetted_bindings_compile_locked_and_pass_live_e2e() {
    let dir = std::env::temp_dir().join(format!("r2r_axum_bind_v0_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(dir.join("config")).unwrap();
    write_v0_bindings_dir(&dir);

    let app_path = dir.join("config/application.rbst");
    let app_src = r#"application "v0_bindings_smoke", version: "0.1.0" do
  use_bindings :sanitizer
  use_bindings :onebox
  use_bindings :gzip
  use_bindings :http
  use_bindings :webhook_hmac

  params :CleanIn do
    field :html, :string, in: :json
  end

  params :OneboxIn do
    field :host, :string, in: :json
    field :html, :string, in: :json
  end

  params :GzipIn do
    field :text, :string, in: :json
  end

  params :FetchIn do
    field :url, :string, in: :json
  end

  params :WebhookIn do
    field :secret, :string, in: :json
    field :payload, :string, in: :json
    field :sig, :string, in: :json
  end

  post "/clean", params: :CleanIn do
    clean = Sanitizer.clean(params[:html])
    render json: { clean: clean }
  end

  post "/onebox", params: :OneboxIn do
    card = Onebox.extract(params[:host], params[:html])
    render json: { title: card.title, image_url: card.image_url }
  end

  post "/gzip", params: :GzipIn do
    raw = params[:text].bytes
    compressed = Gzip.compress(raw)
    restored = Gzip.decompress(compressed)
    render json: { restored: restored.to_s, compressed_len: compressed.length }
  end

  post "/fetch", params: :FetchIn do
    body = Http.get(params[:url])
    render json: { body: body }
  end

  post "/webhook", params: :WebhookIn do
    ok = WebhookHmac.verify(params[:secret], params[:payload].bytes, params[:sig])
    render json: { verified: ok }
  end
end
"#;
    fs::write(&app_path, app_src).unwrap();

    let ir = compile(&app_path.to_string_lossy(), app_src).expect("compile v0 bindings app");
    assert_eq!(ir.cp5c.bindings.len(), 5);
    let mut files = emit::files(&ir);
    assert!(files.contains_key("Cargo.lock"), "all 5 Stage V0 crates must pin Cargo.lock from VETTED_LOCK");
    assert!(files.contains_key("src/bindings.rs"));

    let extra_tests = r#"
#[cfg(test)]
mod v0_e2e_tests {
    use super::*;
    use axum::http::StatusCode;

    async fn post_json(base: &str, uri: &str, body: serde_json::Value) -> (StatusCode, serde_json::Value) {
        let resp = bindings::state_http_client()
            .post(format!("{base}{uri}"))
            .header("content-type", "application/json")
            .body(body.to_string())
            .send()
            .await
            .unwrap();
        let status = StatusCode::from_u16(resp.status().as_u16()).unwrap();
        let text = resp.text().await.unwrap();
        (status, serde_json::from_str(&text).unwrap())
    }

    #[tokio::test]
    async fn all_five_bindings_work_end_to_end() {
        bindings::init_bindings().expect("boot state init");
        let app_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let app_addr = app_listener.local_addr().unwrap();
        let app_srv = tokio::spawn(async move { axum::serve(app_listener, routes::router()).await.unwrap(); });
        let base = format!("http://{app_addr}");

        let (st, j) = post_json(&base, "/clean", serde_json::json!({
            "html": "<script>evil()</script><p>hello</p>"
        })).await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(j["clean"], "<p>hello</p>");

        let (st, j) = post_json(&base, "/onebox", serde_json::json!({
            "host": "93.184.216.34",
            "html": "<html><head><title>Sokuryu</title><meta property=\"og:image\" content=\"https://example.com/og.png\"></head></html>"
        })).await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(j["title"], "Sokuryu");
        assert_eq!(j["image_url"], "https://example.com/og.png");

        let (st, j) = post_json(&base, "/onebox", serde_json::json!({
            "host": "169.254.169.254",
            "html": "<title>secret</title>"
        })).await;
        assert_eq!(st, StatusCode::INTERNAL_SERVER_ERROR);
        assert!(j["error"].as_str().unwrap().contains("ssrf blocked"));

        let payload = "hello sokuryu ".repeat(32);
        let (st, j) = post_json(&base, "/gzip", serde_json::json!({ "text": payload })).await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(j["restored"], payload);
        assert!(j["compressed_len"].as_i64().unwrap() < payload.len() as i64);

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let mock_app = axum::Router::new().route("/ping", axum::routing::get(|| async { "pong-from-loopback" }));
        let srv = tokio::spawn(async move { axum::serve(listener, mock_app).await.unwrap(); });
        let (st, j) = post_json(&base, "/fetch", serde_json::json!({
            "url": format!("http://{addr}/ping")
        })).await;
        srv.abort();
        assert_eq!(st, StatusCode::OK);
        assert_eq!(j["body"], "pong-from-loopback");

        let sig = bindings::webhook_hmac_sign_hex("whsec_test", b"{\"event\":\"paid\"}");
        let (st, j) = post_json(&base, "/webhook", serde_json::json!({
            "secret": "whsec_test",
            "payload": "{\"event\":\"paid\"}",
            "sig": sig
        })).await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(j["verified"], true);

        let (st, j) = post_json(&base, "/webhook", serde_json::json!({
            "secret": "whsec_test",
            "payload": "{\"event\":\"paid\"}",
            "sig": "0000000000000000000000000000000000000000000000000000000000000000"
        })).await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(j["verified"], false);
        app_srv.abort();
    }
}
"#;
    files.get_mut("src/main.rs").unwrap().push_str(extra_tests);

    let out_dir = dir.join("emitted");
    for (rel, content) in &files {
        let dst = out_dir.join(rel);
        if let Some(p) = dst.parent() {
            fs::create_dir_all(p).unwrap();
        }
        fs::write(&dst, content).unwrap();
    }
    let target_dir = shared_emitted_target_dir();
    let out = run_cargo_offline_first(&["test", "--locked"], &out_dir.join("Cargo.toml"), Some(&target_dir), true);
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    let _ = fs::remove_dir_all(&dir);
    assert!(out.status.success(), "Stage V0 E2E failed:\nSTDOUT:\n{stdout}\nSTDERR:\n{stderr}");
    assert!(stdout.contains("binding_sanitizer_clean_example_1 ... ok"), "{stdout}");
    assert!(stdout.contains("all_five_bindings_work_end_to_end ... ok"), "{stdout}");
}

#[test]
fn set_rust_none_rejects_use_bindings_with_e_pure() {
    let dir = std::env::temp_dir().join(format!("r2r_axum_bind_pure_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(dir.join("bindings")).unwrap();
    fs::write(
        dir.join("bindings/sanitizer.rbst"),
        "module Sanitizer\n  crate \"ammonia\", \"4.2\"\n  sig { params(html: String).returns(String) }\n  rust \"ammonia::clean(html)\"\n  def self.clean(html); end\nend\n",
    ).unwrap();
    let app_path = dir.join("app.rbst");
    let src = "application \"pure_app\", version: \"0.1.0\" do\n  set :rust, :none\n  use_bindings :sanitizer\n  get \"/\" do\n    text \"ok\"\n  end\nend\n";
    fs::write(&app_path, src).unwrap();
    let err = compile(&app_path.to_string_lossy(), src).unwrap_err();
    let _ = fs::remove_dir_all(&dir);
    assert_eq!(err.diagnostics[0].code.as_deref(), Some("E-PURE"));
    assert!(err.diagnostics[0].message.contains("use_bindings :sanitizer"));
}
