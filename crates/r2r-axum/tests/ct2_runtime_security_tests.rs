//! Live `--locked --offline` runtime security oracle tests for Wave CT-2a (constant-time ops,
//! verify-before-cache cookies, keyed HMAC caches, branchless hex, and redacted Debug).

use crate::common;
use r2r_axum::{compile, emit_files};
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

fn make_temp_dir(prefix: &str) -> PathBuf {
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let id = SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("r2r_axum_ct2_{prefix}_{}_{}", std::process::id(), id));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn run_emitted_tests(prefix: &str, mut files: BTreeMap<String, String>, extra_tests: &str, expected_test: &str) {
    assert!(files.contains_key("Cargo.lock"), "{prefix}: Cargo.lock must be pinned");
    files.get_mut("src/main.rs").unwrap().push_str(extra_tests);
    let dir = make_temp_dir(prefix);
    for (rel, content) in &files {
        let full = dir.join(rel);
        if let Some(p) = full.parent() { std::fs::create_dir_all(p).unwrap(); }
        std::fs::write(full, content).unwrap();
    }
    let target_dir = common::shared_emitted_target_dir();
    let out = common::run_cargo_offline_first(&["test", "--locked"], &dir.join("Cargo.toml"), Some(&target_dir), true);
    let _ = std::fs::remove_dir_all(&dir);
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "{prefix} failed RUSTFLAGS=-Dwarnings cargo test --locked:\nSTDOUT:\n{stdout}\nSTDERR:\n{stderr}");
    assert!(stdout.contains(expected_test), "{prefix} did not execute `{expected_test}`:\n{stdout}");
}

#[test]
fn compiled_auth_crypto_rails_storage_webpush_webhooks_runtime_oracle() {
    let src = r##"
application "ct2_sec_app1", version: "0.1.0" do
  set :rust, :none
  setting :secret_key, env: "SECRET_KEY_BASE", default: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef", secret: true
  cookies secret: :secret_key, format: :rails7

  auth do
    kernel :auth_core, over: :direct
    principal :user, id: :i64, claims: [:email]
    scope :read, bit: 0
    role :viewer, scopes: [:read]
    key_epoch current: 1, accept_previous: true, secret_env: "CT2_AUTH_SECRET"
    oauth2 resource: "https://api.ct2.test", issuer: "https://auth.ct2.test", pkce: :s256, authorize_path: "/oauth/authorize", token_path: "/oauth/token"
  end

  credentials path: "config/credentials.yml.enc", key_env: "CT2_MASTER_KEY"
  web_push subject: "mailto:ops@ct2.test", public_key_env: "VAPID_PUB", private_key_env: "VAPID_PRIV", allow_http_local: true
  webhook :hook_in, path: "/hooks/in", secret_env: "HOOK_SECRET"

  post "/tokens" do
    sid = rails_signed_id_for(42, purpose: "join", secret: :secret_key)
    digest = bcrypt_hash("secret")
    ok = bcrypt_verify("secret", digest)
    render json: { sid: sid, ok: ok }
  end

  get "/blob" do
    text(active_storage_key())
  end
end
"##;
    let ir = compile("ct2_sec_app1.rbst", src).unwrap();
    let files = emit_files(&ir);

    // Structural anti-regression checks on emitted sources.
    assert!(!files["src/rails_crypto.rs"].contains("fnv1a_bytes"));
    assert!(files["src/auth_crypto.rs"].contains("subtle::ConstantTimeEq"));
    assert!(!files["src/active_storage.rs"].contains("cached_secret.as_slice() == secret"));

    run_emitted_tests("app1", files, APP1_RUNTIME_TESTS, "ct2_app1_runtime_oracle");
}

#[test]
fn compiled_sigv4_storage_presign_and_legacy_session_runtime_oracle() {
    let src = r##"
application "ct2_sec_app2", version: "0.1.0" do
  set :rust, :none
  storage :s3, bucket_env: "APP_S3_BUCKET", region_env: "APP_S3_REGION", endpoint_env: "APP_S3_ENDPOINT"
  legacy_session :rails8, purpose: "session"
  get "/health" do
    render plain: "ok"
  end
end
"##;
    let ir = compile("ct2_sec_app2.rbst", src).unwrap();
    let files = emit_files(&ir);
    run_emitted_tests("app2", files, APP2_RUNTIME_TESTS, "ct2_app2_runtime_oracle");
}

const APP1_RUNTIME_TESTS: &str = r##"
#[cfg(test)]
mod ct2_app1_tests {
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};

    fn flip_last_hex(s: &str) -> String {
        let (prefix, last) = s.split_at(s.len() - 1);
        format!("{prefix}{}", if last == "0" { "1" } else { "0" })
    }

    fn is_lower_hex(s: &str) -> bool {
        !s.is_empty() && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    }

    #[tokio::test]
    async fn ct2_app1_runtime_oracle() {
        // 1. auth_crypto::ct_eq + password hashing + PKCE S256
        assert!(crate::auth_crypto::ct_eq(b"ct2-token", b"ct2-token"));
        assert!(crate::auth_crypto::ct_eq(b"", b""));
        assert!(!crate::auth_crypto::ct_eq(b"ct2-token", b"bt2-token"));
        assert!(!crate::auth_crypto::ct_eq(b"ct2-token", b"ct2-tokem"));
        assert!(!crate::auth_crypto::ct_eq(b"", b"a"));
        assert!(!crate::auth_crypto::ct_eq(b"a", b""));
        assert!(!crate::auth_crypto::ct_eq(b"abc", b"abcd"));
        assert!(!crate::auth_crypto::ct_eq(b"abcd", b"abc"));

        let phc = crate::auth_crypto::hash_password(b"ct2-pw", b"salt123456789012", 1024, 1, 1).unwrap();
        assert!(crate::auth_crypto::verify_password(b"ct2-pw", &phc));
        assert!(!crate::auth_crypto::verify_password(b"wrong-pw", &phc));
        let def_phc = crate::auth_crypto::hash_password_default("ct2-def-pw").unwrap();
        assert!(crate::auth_crypto::verify_password(b"ct2-def-pw", &def_phc));
        assert!(!crate::auth_crypto::verify_password(b"ct2-def-xx", &def_phc));

        let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
        let digest = ring::digest::digest(&ring::digest::SHA256, verifier.as_bytes());
        let challenge = URL_SAFE_NO_PAD.encode(digest.as_ref());
        assert!(crate::auth::verify_pkce_s256(verifier, &challenge));
        assert!(!crate::auth::verify_pkce_s256(&flip_last_hex(verifier), &challenge));

        // 2. web_crypto HMAC + AEAD cookie roundtrip & negative tamper/name checks
        crate::web_runtime::init_web_keys_from_bytes(b"0123456789abcdef0123456789abcdef").unwrap();
        let hmac_tok = crate::web_runtime::sign_cookie_value_hmac("sid", "u42").unwrap();
        assert_eq!(crate::web_runtime::verify_signed_cookie_hmac("sid", &hmac_tok).as_deref(), Some("u42"));
        assert_eq!(crate::web_runtime::verify_signed_cookie_hmac("other", &hmac_tok), None);
        assert_eq!(crate::web_runtime::verify_signed_cookie_hmac("sid", &flip_last_hex(&hmac_tok)), None);
        let enc_tok = crate::web_runtime::encrypt_cookie_value("sid", "secret-u42").unwrap();
        assert_eq!(crate::web_runtime::decrypt_cookie_value("sid", &enc_tok).as_deref(), Some("secret-u42"));
        assert_eq!(crate::web_runtime::decrypt_cookie_value("other", &enc_tok), None);

        // 3. rails_crypto verify-before-cache cookie, branchless hex, signed IDs, bcrypt
        let sec_a = b"ct2-rails-secret-alpha-0123456789";
        let sec_b = b"ct2-rails-secret-bravo-0123456789";
        let c_tok = crate::rails_crypto::sign_rails7_cookie(sec_a, "session", "alice");
        assert_eq!(crate::rails_crypto::verify_rails7_cookie(sec_a, "session", &c_tok).as_deref(), Some("alice"));
        assert_eq!(crate::rails_crypto::verify_rails7_cookie(sec_a, "session", &c_tok).as_deref(), Some("alice"));
        assert_eq!(crate::rails_crypto::verify_rails7_cookie(sec_a, "session", &flip_last_hex(&c_tok)), None);
        assert_eq!(crate::rails_crypto::verify_rails7_cookie(sec_b, "session", &c_tok), None);
        assert_eq!(crate::rails_crypto::verify_rails7_cookie(sec_a, "other", &c_tok), None);
        let c_exp = crate::rails_crypto::sign_rails7_cookie_with_exp(sec_a, "session", "old", Some(0));
        assert_eq!(crate::rails_crypto::verify_rails7_cookie(sec_a, "session", &c_exp), None);

        let sid = crate::rails_crypto::rails_signed_id_for(sec_a, 42, "join");
        let (_, sid_hex) = sid.split_once("--").unwrap();
        assert!(is_lower_hex(sid_hex), "signed id hex must be lowercase: {sid_hex}");
        assert_eq!(crate::rails_crypto::find_signed(sec_a, &sid, "join", false), Some(42));
        assert_eq!(crate::rails_crypto::find_signed(sec_a, &flip_last_hex(&sid), "join", false), None);
        assert_eq!(crate::rails_crypto::find_signed(sec_b, &sid, "join", false), None);
        assert_eq!(crate::rails_crypto::find_signed(sec_a, &sid, "other", false), None);
        let sid_exp = crate::rails_crypto::rails_signed_id_for_expiring(sec_a, 42, "join", -10);
        assert_eq!(crate::rails_crypto::find_signed(sec_a, &sid_exp, "join", true), None);

        let bc = crate::rails_crypto::bcrypt_hash("ct2-bcrypt").await.unwrap();
        assert!(crate::rails_crypto::bcrypt_verify("ct2-bcrypt", &bc).await);
        assert!(!crate::rails_crypto::bcrypt_verify("ct2-wrong", &bc).await);

        let ascii_all: String = (0u8..=127u8).map(|b| b as char).collect();
        let quoted = crate::rails_crypto::rack_quote(&ascii_all);
        assert_eq!(crate::rails_crypto::rack_unquote(&quoted).as_deref(), Some(ascii_all.as_str()));
        assert!(quoted.contains("%00") && quoted.contains("%0F") && quoted.contains("%7F"));
        assert_eq!(crate::rails_crypto::rack_unquote("%ZZ"), None);

        // 4. active_storage keyed HMAC cache & branchless hex
        let blob_tok = crate::active_storage::active_storage_blob_id(sec_a, 42);
        let (_, blob_hex) = blob_tok.split_once("--").unwrap();
        assert!(is_lower_hex(blob_hex));
        assert_eq!(crate::active_storage::active_storage_verified_id(sec_a, &blob_tok), Some(42));
        assert_eq!(crate::active_storage::active_storage_verified_id(sec_b, &blob_tok), None);
        assert_eq!(crate::active_storage::active_storage_verified_id(sec_a, &flip_last_hex(&blob_tok)), None);

        // 5. Redacted Debug (CredentialsStore, VapidConfig, WebPushSubscription)
        let store = crate::credentials::CredentialsStore::from_yaml("stripe:\n  api_key: sk_live_SUPER_SECRET_999\n");
        let store_dbg = format!("{store:?}");
        assert!(store_dbg.contains("[REDACTED]") && !store_dbg.contains("sk_live_SUPER_SECRET_999"));

        let vcfg = crate::web_push::VapidConfig {
            subject: "mailto:ops@ct2.test".into(),
            public_key_b64: "pub".into(),
            private_key_b64: "VAPID_PRIV_SECRET_777".into(),
            ttl_secs: 60,
            timeout_secs: 5,
            allow_http_local: true,
        };
        let vcfg_dbg = format!("{vcfg:?}");
        assert!(vcfg_dbg.contains("[REDACTED]") && !vcfg_dbg.contains("VAPID_PRIV_SECRET_777"));

        let sub = crate::web_push::WebPushSubscription {
            endpoint: "https://push.ct2.test/1".into(),
            p256dh: "p256".into(),
            auth: "PUSH_AUTH_SECRET_888".into(),
        };
        let sub_dbg = format!("{sub:?}");
        assert!(sub_dbg.contains("[REDACTED]") && !sub_dbg.contains("PUSH_AUTH_SECRET_888"));

        // 6. Webhooks live signing & verification
        let ts = 1_700_000_000u64;
        let body = br#"{"event":"paid"}"#;
        let sig = crate::webhooks::compute_signature_hex("whsec_ct2", ts, body);
        assert!(is_lower_hex(&sig));
        assert_eq!(crate::webhooks::verify_signature("whsec_ct2", &ts.to_string(), &format!("sha256={sig}"), body, ts, 300), Ok(ts));
        assert!(crate::webhooks::verify_signature("whsec_ct2", &ts.to_string(), &format!("sha256={}", flip_last_hex(&sig)), body, ts, 300).is_err());
        assert!(crate::webhooks::verify_signature("whsec_ct2", &ts.to_string(), "sha256=zzzz", body, ts, 300).is_err());
    }
}
"##;

const APP2_RUNTIME_TESTS: &str = r##"
#[cfg(test)]
mod ct2_app2_tests {
    fn flip_last_hex(s: &str) -> String {
        let (prefix, last) = s.split_at(s.len() - 1);
        format!("{prefix}{}", if last == "0" { "1" } else { "0" })
    }

    #[test]
    fn ct2_app2_runtime_oracle() {
        // 1. Redacted Debug on SigV4 StorageService
        let svc = crate::storage::StorageService::new(
            "bucket".into(), "us-east-1".into(), "https://s3.ct2.test".into(),
            "AKIA_TEST".into(), "AWS_SUPER_SECRET_XYZ".into(), 1024,
        );
        let dbg = format!("{svc:?}");
        assert!(dbg.contains("[REDACTED]") && !dbg.contains("AWS_SUPER_SECRET_XYZ"));

        // 2. SigV4 header signing + local presign roundtrip & tamper rejection
        let hdrs = crate::storage::sign_sigv4_headers(
            "GET", "s3.ct2.test", "/bucket/k", "", "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            "us-east-1", "s3", "AKIA_TEST", "AWS_SUPER_SECRET_XYZ", "20260101T000000Z",
        );
        let auth = hdrs.iter().find(|(k, _)| k == "Authorization").map(|(_, v)| v.as_str()).unwrap();
        let sig_hex = auth.split("Signature=").nth(1).unwrap();
        assert_eq!(sig_hex.len(), 64);
        assert!(sig_hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')));

        std::env::remove_var("SOKURYU_STORAGE_SECRET");
        std::env::remove_var("SECRET_KEY_BASE");
        let now = 1_700_000_000i64;
        assert!(crate::storage::presign_local_upload_at("uploads/a.txt", Some("text/plain"), 5, None, 60, now, "local").is_err());
        std::env::set_var("SOKURYU_STORAGE_SECRET", "ct2-storage-signing-secret-0123456789abcdef");
        let k1 = crate::storage::generate_blob_key().unwrap();
        let k2 = crate::storage::generate_blob_key().unwrap();
        assert_eq!(k1.len(), 32);
        assert_ne!(k1, k2);
        let h_sha = crate::storage::compute_sha256_hex(b"hello");
        assert!(crate::storage::verify_sha256_hex_ct(&h_sha, &h_sha.to_ascii_uppercase()));
        assert!(!crate::storage::verify_sha256_hex_ct(&h_sha, &flip_last_hex(&h_sha)));
        let spec = crate::storage::presign_local_upload_at("uploads/a.txt", Some("text/plain"), 5, None, 60, now, "local").unwrap();
        let claims = crate::storage::verify_local_upload_token_at(&spec.signed_id, now).unwrap();
        assert_eq!(claims.key, "uploads/a.txt");
        assert!(crate::storage::verify_local_upload_token_at(&flip_last_hex(&spec.signed_id), now).is_err());

        // 3. LegacySession verify_rails8_cookie & parse_sanctum_bearer
        let secret = b"legacy-secret-key-base";
        let valid_cookie = "eyJfcmFpbHMiOnsibWVzc2FnZSI6eyJ1c2VyX2lkIjo3fSwiZXhwIjo0MTAyNDQ0ODAwLCJwdXIiOiJzZXNzaW9uIn19--7ed5cf50f1749e3ac04e35c4840394910346a94c1a26d82a67bdfae05d05727b";
        let parsed = crate::legacy_session::verify_rails8_cookie(valid_cookie, secret).unwrap();
        assert_eq!(parsed["user_id"].as_i64(), Some(7));
        assert!(crate::legacy_session::verify_rails8_cookie(&flip_last_hex(valid_cookie), secret).is_err());
        assert!(crate::legacy_session::verify_rails8_cookie(valid_cookie, b"wrong-secret").is_err());

        let tok = crate::legacy_session::parse_sanctum_bearer("Bearer 7|sanctum_secret_abc").unwrap();
        assert_eq!(tok.id, 7);
        assert!(tok.token_hash.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')));
        assert!(crate::legacy_session::parse_sanctum_bearer("Bearer 0|bad").is_none());
        assert!(crate::legacy_session::parse_sanctum_bearer("Basic xyz").is_none());
    }
}
"##;
