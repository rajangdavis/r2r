use r2r_axum::{compile, emit_files};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use crate::common;

fn make_temp_dir(prefix: &str) -> PathBuf {
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let id = SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("r2r_axum_r4b_{prefix}_{}_{}", std::process::id(), id));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn run_live_crate(dir: &std::path::Path, files: &std::collections::BTreeMap<String, String>) {
    for (rel, content) in files {
        let full = dir.join(rel);
        if let Some(p) = full.parent() { std::fs::create_dir_all(p).unwrap(); }
        std::fs::write(full, content).unwrap();
    }
    let target_dir = common::shared_emitted_target_dir();
    let out = common::run_cargo_offline_first(&["test", "--locked"], &dir.join("Cargo.toml"), Some(&target_dir), true);
    assert!(
        out.status.success(),
        "emitted R4b crate failed RUSTFLAGS=-Dwarnings cargo test --locked:\nSTDOUT:\n{}\nSTDERR:\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
}

#[test]
fn r4b_cache_sqlite_and_memory_live_e2e_oracle() {
    let src = r##"
application "r4b_cache_e2e", version: "0.1.0" do
  set :rust, :none
  use_layer :method_override
  cache :sqlite, default_ttl: 30, namespace: "e2e", race_condition_ttl: 15
  get "/fetch/:key" do
    cache.fetch(params[:key], version: "v1", race_condition_ttl: 15, expires_in: 30) { "val-v1" }
  end
  post "/write/:key" do
    cache.write(params[:key], "manual-v2", expires_in: 30, version: "v2")
  end
  get "/read/:key" do
    cache.read(params[:key], version: "v2")
  end
end
"##;
    let ir = compile("r4b_cache_e2e.rbst", src).unwrap();
    let mut files = emit_files(&ir);
    assert!(files.contains_key("Cargo.lock"), "SQLite cache + tower app must pin Cargo.lock");
    files.get_mut("src/main.rs").unwrap().push_str(CACHE_E2E_TESTS);
    let dir = make_temp_dir("cache_e2e");
    run_live_crate(&dir, &files);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn r4b_storage_mirror_failover_presign_direct_upload_and_analyzers_e2e_oracle() {
    let dir = make_temp_dir("storage_e2e");
    let app_dir = dir.join("app");
    std::fs::create_dir_all(app_dir.join("config")).unwrap();
    let storage_yml = r##"
local_primary:
  service: Disk
  root: storage/pri
local_replica:
  service: Disk
  root: storage/rep
s3_backup:
  service: S3
  bucket: <%= ENV["S3_BUCKET"] %>
  region: ${S3_REGION}
  endpoint: ${S3_ENDPOINT}
gcs_backup:
  service: GCS
  bucket: <%= ENV.fetch("GCS_BUCKET") %>
  region: ${GCS_REGION}
  endpoint: ${GCS_ENDPOINT}
production_mirror:
  service: Mirror
  primary: local_primary
  mirrors:
    - local_replica
  mirror_mode: strict
"##;
    std::fs::write(app_dir.join("config/storage.yml"), storage_yml).unwrap();
    let app_src = r##"
application "r4b_storage_e2e", version: "0.1.0" do
  set :rust, :none
  use_layer :method_override
  set :jobs_backend, :sqlite
  storage :production_mirror, direct_uploads: true, direct_upload_ttl: 300, analyzers: true
  post "/dsl/presign/:key" do
    storage.presign_upload(params[:key], content_type: "image/png", byte_size: 32, expires_in: 120)
  end
  post "/dsl/analyze/:key" do
    storage.analyze_later(params[:key], content_type: "image/png")
  end
  get "/dsl/meta/:key" do
    storage.metadata(params[:key])
  end
end
"##;
    let app_rbst = app_dir.join("app.rbst");
    std::fs::write(&app_rbst, app_src).unwrap();
    let ir = compile(&app_rbst.to_string_lossy(), app_src).unwrap();
    let mut files = emit_files(&ir);
    assert!(files.contains_key("Cargo.lock"), "Storage mirror + direct_uploads + sqlite jobs must pin Cargo.lock");
    assert!(files.contains_key("src/storage_routes.rs"));
    assert!(!files["src/storage.rs"].contains("axum::"));
    assert!(!files["src/storage.rs"].contains("crate::routes"));
    files.get_mut("src/main.rs").unwrap().push_str(STORAGE_E2E_TESTS);
    let out_dir = dir.join("out");
    run_live_crate(&out_dir, &files);
    let _ = std::fs::remove_dir_all(&dir);
}

const CACHE_E2E_TESTS: &str = r##"
#[cfg(test)]
mod r4b_cache_oracle {
    use super::*;
    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use std::sync::{Arc, atomic::{AtomicUsize, Ordering}};
    use tower::ServiceExt as _;

    #[tokio::test]
    async fn sqlite_singleflight_swr_version_ns_cancel_and_http_routes() {
        let tmp = std::env::temp_dir().join(format!("r4b_cache_db_{}.sqlite", std::process::id()));
        let _ = std::fs::remove_file(&tmp);
        let c = Arc::new(cache::SokuryuCache::open(&tmp.to_string_lossy(), 30).unwrap());
        let calls = Arc::new(AtomicUsize::new(0));
        let mut tasks = Vec::new();
        for _ in 0..16 {
            let (c2, calls2) = (Arc::clone(&c), Arc::clone(&calls));
            tasks.push(tokio::spawn(async move {
                c2.fetch::<String, _, _>("hot_item", Some(30), || async move {
                    calls2.fetch_add(1, Ordering::SeqCst);
                    tokio::time::sleep(std::time::Duration::from_millis(35)).await;
                    Ok("fresh-item".to_string())
                }).await
            }));
        }
        for t in tasks { assert_eq!(t.await.unwrap().unwrap(), "fresh-item"); }
        assert_eq!(calls.load(Ordering::SeqCst), 1, "16 concurrent misses must coalesce to 1");

        c.write_raw("swr_k", "{\"__sokuryu_v\":1,\"ver\":\"v1\",\"exp\":0,\"val\":\"stale_v1\"}".to_string(), Some(30)).unwrap();
        let c_lead = Arc::clone(&c);
        let lead = tokio::spawn(async move {
            c_lead.fetch_with_options::<String, _, _>(
                "swr_k",
                cache::CacheFetchOptions { version: Some("v1".into()), race_condition_ttl: Some(15), ..Default::default() },
                || async { tokio::time::sleep(std::time::Duration::from_millis(50)).await; Err("upstream down".to_string()) },
            ).await
        });
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        let follower = c.fetch_with_options::<String, _, _>(
            "swr_k",
            cache::CacheFetchOptions { version: Some("v1".into()), race_condition_ttl: Some(15), ..Default::default() },
            || async { panic!("follower must receive stale without computing"); },
        ).await.unwrap();
        assert_eq!(follower, "stale_v1");
        assert_eq!(lead.await.unwrap().unwrap(), "stale_v1");

        let ver_miss = c.fetch_with_options::<String, _, _>(
            "swr_k",
            cache::CacheFetchOptions { version: Some("v2".into()), race_condition_ttl: Some(15), ..Default::default() },
            || async { Ok("hard-miss-v2".to_string()) },
        ).await.unwrap();
        assert_eq!(ver_miss, "hard-miss-v2");

        let ns_b = cache::SokuryuCache::open(&tmp.to_string_lossy(), 30).unwrap().with_namespace("other_ns");
        ns_b.write("shared_name", &"from_other_ns".to_string(), Some(30)).unwrap();
        assert!(c.read::<String>("shared_name").is_none());
        assert_eq!(ns_b.read::<String>("shared_name").as_deref(), Some("from_other_ns"));

        let c_ab = Arc::clone(&c);
        let h_ab = tokio::spawn(async move {
            c_ab.fetch::<String, _, _>("abort_k", Some(30), || async { tokio::time::sleep(std::time::Duration::from_secs(5)).await; Ok("never".to_string()) }).await
        });
        tokio::time::sleep(std::time::Duration::from_millis(15)).await;
        h_ab.abort();
        let _ = h_ab.await;
        assert_eq!(c.fetch::<String, _, _>("abort_k", Some(30), || async { Ok("after-abort".to_string()) }).await.unwrap(), "after-abort");

        let db_path = std::env::temp_dir().join(format!("r4b_http_cache_{}.sqlite", std::process::id()));
        let _ = std::fs::remove_file(&db_path);
        cache::init_cache(cache::SokuryuCache::open(&db_path.to_string_lossy(), 30).unwrap());
        let r1 = routes::router().oneshot(Request::builder().uri("/fetch/alpha").body(Body::empty()).unwrap()).await.unwrap();
        assert_eq!(r1.status(), StatusCode::OK);
        let b1 = axum::body::to_bytes(r1.into_body(), 1024).await.unwrap();
        assert_eq!(&b1[..], b"val-v1");
        let r2 = routes::router().oneshot(Request::builder().method("POST").uri("/write/beta").body(Body::empty()).unwrap()).await.unwrap();
        assert_eq!(r2.status(), StatusCode::NO_CONTENT);
        let r3 = routes::router().oneshot(Request::builder().uri("/read/beta").body(Body::empty()).unwrap()).await.unwrap();
        assert_eq!(r3.status(), StatusCode::OK);
        let b3 = axum::body::to_bytes(r3.into_body(), 1024).await.unwrap();
        assert_eq!(&b3[..], b"manual-v2");
        let _ = std::fs::remove_file(&tmp);
        let _ = std::fs::remove_file(&db_path);
    }
}
"##;

const STORAGE_E2E_TESTS: &str = r##"
#[cfg(test)]
mod r4b_storage_oracle {
    use super::*;
    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use tower::ServiceExt as _;

    fn ref_hmac_hex(key: &[u8], data: &[u8]) -> String {
        let k = ::ring::hmac::Key::new(::ring::hmac::HMAC_SHA256, key);
        ::hex::encode(::ring::hmac::sign(&k, data).as_ref())
    }

    fn minimal_png_2x3() -> Vec<u8> {
        let mut png = vec![0x89, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a];
        png.extend_from_slice(&13u32.to_be_bytes());
        png.extend_from_slice(b"IHDR");
        png.extend_from_slice(&2u32.to_be_bytes());
        png.extend_from_slice(&3u32.to_be_bytes());
        png.extend_from_slice(&[8, 2, 0, 0, 0, 0, 0, 0, 0]);
        png
    }

    #[test]
    fn sigv4_presigned_urls_s3_gcs_vector_and_ttl_bounds() {
        let spec_s3 = storage::presign_sigv4_url_at(
            "PUT", "https://s3.us-east-1.amazonaws.com", "my-bkt", "us-east-1", "s3",
            "AKIAIOSFODNN7EXAMPLE", "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
            "uploads/pic.png", Some("image/png"), None, 300, "20261219T010203Z", 1_797_642_123,
        ).unwrap();
        assert!(spec_s3.url.contains("X-Amz-Algorithm=AWS4-HMAC-SHA256"));
        assert!(spec_s3.url.contains("X-Amz-Credential=AKIAIOSFODNN7EXAMPLE%2F20261219%2Fus-east-1%2Fs3%2Faws4_request"));
        assert!(spec_s3.url.contains("X-Amz-Date=20261219T010203Z"));
        assert!(spec_s3.url.contains("X-Amz-Expires=300"));
        assert!(spec_s3.url.contains("X-Amz-SignedHeaders=content-type%3Bhost"));

        let canonical_req = "PUT\n/my-bkt/uploads/pic.png\nX-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential=AKIAIOSFODNN7EXAMPLE%2F20261219%2Fus-east-1%2Fs3%2Faws4_request&X-Amz-Date=20261219T010203Z&X-Amz-Expires=300&X-Amz-SignedHeaders=content-type%3Bhost\ncontent-type:image/png\nhost:s3.us-east-1.amazonaws.com\n\ncontent-type;host\nUNSIGNED-PAYLOAD";
        let sts = format!("AWS4-HMAC-SHA256\n20261219T010203Z\n20261219/us-east-1/s3/aws4_request\n{}", storage::compute_sha256_hex(canonical_req.as_bytes()));
        let kd = ::ring::hmac::sign(&::ring::hmac::Key::new(::ring::hmac::HMAC_SHA256, b"AWS4wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"), b"20261219");
        let kr = ::ring::hmac::sign(&::ring::hmac::Key::new(::ring::hmac::HMAC_SHA256, kd.as_ref()), b"us-east-1");
        let ks = ::ring::hmac::sign(&::ring::hmac::Key::new(::ring::hmac::HMAC_SHA256, kr.as_ref()), b"s3");
        let ksig = ::ring::hmac::sign(&::ring::hmac::Key::new(::ring::hmac::HMAC_SHA256, ks.as_ref()), b"aws4_request");
        let expected_sig = ref_hmac_hex(ksig.as_ref(), sts.as_bytes());
        assert_eq!(spec_s3.signed_id, expected_sig);
        assert!(spec_s3.url.ends_with(&format!("&X-Amz-Signature={expected_sig}")));

        let spec_gcs = storage::presign_sigv4_url_at(
            "GET", "https://storage.googleapis.com", "gcs-bkt", "auto", "s3",
            "GOOG1E", "SECRET", "a/b.txt", None, None, 600, "20261219T010203Z", 1_797_642_123,
        ).unwrap();
        assert!(spec_gcs.url.starts_with("https://storage.googleapis.com/gcs-bkt/a/b.txt?"));
        assert!(storage::presign_sigv4_url_at("PUT", "https://s3.amazonaws.com", "b", "us-east-1", "s3", "a", "s", "k", None, None, 0, "20261219T010203Z", 1).is_err());
        assert!(storage::presign_sigv4_url_at("PUT", "https://s3.amazonaws.com", "b", "us-east-1", "s3", "a", "s", "k", None, None, 604_801, "20261219T010203Z", 1).is_err());
    }

    #[test]
    fn pure_rust_analyzers_sniff_jpeg_gif_svg_and_pdf() {
        let gif = b"GIF89a\x05\x00\x07\x00";
        let mg = storage::analyze_bytes("a.gif", None, gif);
        assert_eq!((mg.content_type.as_str(), mg.width, mg.height), ("image/gif", Some(5), Some(7)));
        let jpeg = [0xFF, 0xD8, 0xFF, 0xC0, 0x00, 0x0B, 8, 0x00, 0x18, 0x00, 0x10, 1, 1, 0x11, 0, 0xFF, 0xD9];
        let mj = storage::analyze_bytes("a.jpg", None, &jpeg);
        assert_eq!((mj.content_type.as_str(), mj.width, mj.height), ("image/jpeg", Some(16), Some(24)));
        let svg = b"<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 120 45\"></svg>";
        let ms = storage::analyze_bytes("a.svg", None, svg);
        assert_eq!((ms.content_type.as_str(), ms.width, ms.height), ("image/svg+xml", Some(120), Some(45)));
        let pdf = b"%PDF-1.7\n1 0 obj<< /Type /Pages /Count 2 >>endobj\n2 0 obj<< /Type /Page >>endobj\n3 0 obj<< /Type /Page >>endobj";
        let mp = storage::analyze_bytes("a.pdf", None, pdf);
        assert_eq!((mp.content_type.as_str(), mp.pages), ("application/pdf", Some(2)));
        for malformed in [&b""[..], b"\x89PNG\r\n\x1a\n", &[0xFF, 0xD8, 0xFF, 0xC0, 0x00, 0x04][..], b"RIFF\x00\x00\x00\x00WEBP"] {
            let mm = storage::analyze_bytes("malformed.bin", None, malformed);
            assert!(mm.analyzed);
        }
    }

    #[tokio::test]
    async fn direct_upload_mirror_failover_and_background_analyzer_e2e() {
        let app = || routes::router().merge(storage_routes::direct_upload_router());
        let png = minimal_png_2x3();
        let cs = storage::compute_sha256_hex(&png);

        std::env::remove_var("SOKURYU_STORAGE_SECRET");
        std::env::remove_var("SECRET_KEY_BASE");
        assert!(storage::presign_local_upload("avatars/unset.png", None, 4, None, 60, "local").is_err(), "missing storage secret must fail closed");

        let storage_secret = "r4b-storage-signing-secret-0123456789abcdef";
        std::env::set_var("SOKURYU_STORAGE_SECRET", storage_secret);

        let req_json = serde_json::json!({
            "filename": "avatar.png", "content_type": "image/png",
            "byte_size": png.len(), "checksum_sha256": cs.to_ascii_uppercase(), "key": "avatars/r4b.png"
        }).to_string();
        let r_unauth = app().oneshot(Request::builder().method("POST").uri("/sokuryu/storage/direct_uploads").header("content-type", "application/json").body(Body::from(req_json.clone())).unwrap()).await.unwrap();
        assert_eq!(r_unauth.status(), StatusCode::UNAUTHORIZED);
        let r_bad_tok = app().oneshot(Request::builder().method("POST").uri("/sokuryu/storage/direct_uploads").header("content-type", "application/json").header("authorization", "Bearer wrong-secret").body(Body::from(req_json.clone())).unwrap()).await.unwrap();
        assert_eq!(r_bad_tok.status(), StatusCode::UNAUTHORIZED);

        for bad_key in ["../escape.png", "/etc/passwd"] {
            let bad_req = serde_json::json!({
                "filename": "avatar.png", "content_type": "image/png",
                "byte_size": png.len(), "key": bad_key
            }).to_string();
            let r_bad_key = app().oneshot(Request::builder().method("POST").uri("/sokuryu/storage/direct_uploads").header("content-type", "application/json").header("authorization", format!("Bearer {storage_secret}")).body(Body::from(bad_req)).unwrap()).await.unwrap();
            assert_eq!(r_bad_key.status(), StatusCode::BAD_REQUEST, "path traversal key {bad_key} must be rejected");
        }

        let r_create = app().oneshot(Request::builder().method("POST").uri("/sokuryu/storage/direct_uploads").header("content-type", "application/json").header("authorization", format!("Bearer {storage_secret}")).body(Body::from(req_json)).unwrap()).await.unwrap();
        assert_eq!(r_create.status(), StatusCode::CREATED);
        let body_bytes = axum::body::to_bytes(r_create.into_body(), 4096).await.unwrap();
        let spec: storage::DirectUploadSpec = serde_json::from_slice(&body_bytes).unwrap();
        assert_eq!(spec.method, "PUT");

        let r_tamper = app().oneshot(Request::builder().method("PUT").uri("/sokuryu/storage/direct_uploads/bad.token").body(Body::from(png.clone())).unwrap()).await.unwrap();
        assert_eq!(r_tamper.status(), StatusCode::FORBIDDEN);
        let r_bad_sz = app().oneshot(Request::builder().method("PUT").uri(&spec.url).body(Body::from(vec![1u8, 2, 3])).unwrap()).await.unwrap();
        assert_eq!(r_bad_sz.status(), StatusCode::UNPROCESSABLE_ENTITY);
        let mut bad_png = png.clone(); bad_png[0] ^= 1;
        let r_bad_cs = app().oneshot(Request::builder().method("PUT").uri(&spec.url).body(Body::from(bad_png)).unwrap()).await.unwrap();
        assert_eq!(r_bad_cs.status(), StatusCode::UNPROCESSABLE_ENTITY);

        let r_put = app().oneshot(Request::builder().method("PUT").uri(&spec.url).body(Body::from(png.clone())).unwrap()).await.unwrap();
        assert_eq!(r_put.status(), StatusCode::NO_CONTENT);

        assert!(std::path::Path::new("storage/pri/avatars/r4b.png").is_file(), "primary must receive blob");
        assert!(std::path::Path::new("storage/rep/avatars/r4b.png").is_file(), "mirror replica must receive blob");
        std::fs::remove_file("storage/pri/avatars/r4b.png").unwrap();
        assert_eq!(storage::global().get("avatars/r4b.png").await.unwrap(), png, "Mirror::get must fall back to replica");

        let failover_svc = storage::StorageService::from_service_name("local_replica", None).unwrap();
        assert_eq!(failover_svc.get("avatars/r4b.png").await.unwrap(), png);
        assert!(storage::StorageService::from_service_name("production_mirror", Some("best_effort")).is_ok());
        assert!(storage::StorageService::from_service_name("nonexistent_svc", None).is_err());

        let (tx, rx) = tokio::sync::watch::channel(false);
        let handle = job_handlers::spawn_sokuryu_worker_loop(
            routes::job_store().clone(), vec!["analyzers".to_string()],
            std::sync::Arc::new(job_handlers::AppJobHandler::new()), rx,
        );
        let mut meta = None;
        for _ in 0..40 {
            if let Some(m) = storage::get_metadata("avatars/r4b.png") { meta = Some(m); break; }
            tokio::time::sleep(std::time::Duration::from_millis(25)).await;
        }
        let _ = tx.send(true);
        let _ = handle.await;
        let meta = meta.expect("background analyzer must populate metadata");
        assert!(meta.analyzed && meta.identified);
        assert_eq!(meta.content_type, "image/png");
        assert_eq!((meta.width, meta.height), (Some(2), Some(3)));

        let dl_url = storage::global().presign_download("avatars/r4b.png", Some(120)).unwrap();
        let dl_tok = dl_url.strip_prefix("/sokuryu/storage/blobs/").expect("local download url");
        let r_dl = app().oneshot(Request::builder().method("GET").uri(&dl_url).body(Body::empty()).unwrap()).await.unwrap();
        assert_eq!(r_dl.status(), StatusCode::OK);
        let dl_bytes = axum::body::to_bytes(r_dl.into_body(), 4096).await.unwrap();
        assert_eq!(&dl_bytes[..], &png[..]);
        let r_confuse_put = app().oneshot(Request::builder().method("PUT").uri(format!("/sokuryu/storage/direct_uploads/{dl_tok}")).body(Body::from(b"pwned".to_vec())).unwrap()).await.unwrap();
        assert_eq!(r_confuse_put.status(), StatusCode::FORBIDDEN, "download token must not authorize PUT upload");
        let r_confuse_get = app().oneshot(Request::builder().method("GET").uri(format!("/sokuryu/storage/blobs/{}", spec.signed_id)).body(Body::empty()).unwrap()).await.unwrap();
        assert_eq!(r_confuse_get.status(), StatusCode::FORBIDDEN, "upload token must not authorize GET download");
        assert!(storage::verify_local_upload_token_at(&spec.signed_id, spec.expires_at_unix).is_err(), "expired boundary must fail closed");

        storage::global().delete("avatars/r4b.png").await.unwrap();
        assert!(!std::path::Path::new("storage/rep/avatars/r4b.png").exists());
    }
}
"##;
