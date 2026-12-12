use r2r_axum::ir::AxumIr;
use r2r_axum::{compile, emit_files};
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

fn make_temp_dir(prefix: &str) -> PathBuf {
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let id = SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "r2r_axum_legacy_{prefix}_{}_{}",
        std::process::id(),
        id
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn err_code(src: &str) -> Option<String> {
    compile("legacy.rbst", src)
        .err()
        .and_then(|e| e.diagnostics.first().and_then(|d| d.code.clone()))
}

fn app_with(body: &str) -> String {
    format!("application \"legacy_app\", version: \"0.1.0\" do\n  set :rust, :none\n{body}\nend\n")
}

const HEALTH: &str = "  get \"/health\" do\n    render plain: \"ok\"\n  end";

fn run_emitted(ir: &AxumIr, extra: &str, prefix: &str) -> BTreeMap<String, String> {
    let mut files = emit_files(ir);
    assert!(files.contains_key("Cargo.lock"), "Cargo.lock must stay pinned");
    files.get_mut("src/main.rs").unwrap().push_str(extra);

    let dir = make_temp_dir(prefix);
    for (rel, content) in &files {
        let full = dir.join(rel);
        if let Some(p) = full.parent() {
            std::fs::create_dir_all(p).unwrap();
        }
        std::fs::write(full, content).unwrap();
    }

    let target_dir = std::env::var_os("CARGO_TARGET_DIR")
        .map(|d| PathBuf::from(d).join("axum_emitted_legacy").join(prefix))
        .unwrap_or_else(|| std::env::temp_dir().join("r2r_axum_emitted_legacy").join(prefix));
    let out = Command::new("cargo")
        .args(["test", "--locked", "--offline", "--manifest-path"])
        .arg(dir.join("Cargo.toml"))
        .arg("--target-dir")
        .arg(&target_dir)
        .env("RUSTFLAGS", "-Dwarnings")
        .output()
        .expect("cargo test should run");
    let _ = std::fs::remove_dir_all(&dir);
    assert!(
        out.status.success(),
        "Emitted legacy_session crate failed RUSTFLAGS=-Dwarnings cargo test --locked --offline:\nSTDOUT:\n{}\nSTDERR:\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
    files
}

#[test]
fn rails8_emits_module_and_pins_lockfile() {
    let src = app_with(&format!("  legacy_session :rails8, purpose: \"session\"\n{HEALTH}"));
    let ir = compile("legacy.rbst", &src).unwrap();
    assert!(ir.legacy_session.is_some());
    let files = emit_files(&ir);
    assert!(files.contains_key("src/legacy_session.rs"), "missing generated module");
    assert!(files.contains_key("Cargo.lock"), "Cargo.lock must stay pinned");
    let module = &files["src/legacy_session.rs"];
    assert!(module.starts_with("#![forbid(unsafe_code)]"));
    assert!(module.contains("pub const KIND: &str = \"rails8\";"));
    assert!(module.contains("pub const COOKIE_NAME: &str = \"session_id\";"));
    assert!(module.contains("pub const SALT: &str = \"signed cookie\";"));
    assert!(module.contains("pub const DIGEST: &str = \"sha256\";"));
    assert!(module.contains("pub fn verify_rails8_cookie"));
    assert!(module.contains("pub fn from_headers"));
    assert!(files["src/main.rs"].contains("mod legacy_session;"));
    assert!(files["Cargo.toml"].contains("ring"));
    assert!(files["Cargo.toml"].contains("base64"));
    for (rel, body) in &files {
        if rel.ends_with(".rs") {
            assert!(!body.contains("unsafe "), "unsafe found in {rel}");
        }
    }
}

#[test]
fn rails_cookie_emits_encryptor_module() {
    let src = app_with(&format!(
        "  legacy_session :rails_cookie, purpose: \"session\"\n{HEALTH}"
    ));
    let ir = compile("legacy.rbst", &src).unwrap();
    let files = emit_files(&ir);
    assert!(files.contains_key("src/legacy_session.rs"));
    assert!(files.contains_key("Cargo.lock"));
    let module = &files["src/legacy_session.rs"];
    assert!(module.contains("pub const KIND: &str = \"rails_cookie\";"));
    assert!(module.contains("pub const COOKIE_NAME: &str = \"_app_session\";"));
    assert!(module.contains("pub const SALT: &str = \"authenticated encrypted cookie\";"));
    assert!(module.contains("pub const CIPHER: &str = \"aes_256_gcm\";"));
    assert!(module.contains("pub fn decrypt_rails_cookie"));
}

#[test]
fn laravel_sanctum_emits_bearer_module() {
    let src = app_with(&format!("  legacy_session :laravel_sanctum\n{HEALTH}"));
    let ir = compile("legacy.rbst", &src).unwrap();
    let files = emit_files(&ir);
    assert!(files.contains_key("src/legacy_session.rs"));
    assert!(files.contains_key("Cargo.lock"));
    let module = &files["src/legacy_session.rs"];
    assert!(module.contains("pub const KIND: &str = \"laravel_sanctum\";"));
    assert!(module.contains("pub const HEADER_NAME: &str = \"Authorization\";"));
    assert!(module.contains("pub fn parse_sanctum_bearer"));
    assert!(module.contains("pub struct SanctumToken"));
}

#[test]
fn plain_app_has_no_legacy_artifacts() {
    let src = app_with(HEALTH);
    let ir = compile("legacy.rbst", &src).unwrap();
    assert!(ir.legacy_session.is_none());
    let files = emit_files(&ir);
    assert!(!files.contains_key("src/legacy_session.rs"));
    assert!(!files["src/main.rs"].contains("legacy_session"));
    assert!(!files["Cargo.toml"].contains("ring"));
    assert!(!files["Cargo.toml"].contains("base64"));
}

#[test]
fn route_expression_access_emits_native_helper() {
    let src = app_with(&format!(
        "  legacy_session :rails8\n  get \"/me\" do\n    render plain: legacy_session[\"user_id\"] || \"guest\"\n  end\n{HEALTH}"
    ));
    let ir = compile("legacy_expr.rbst", &src).unwrap();
    let files = emit_files(&ir);
    assert!(
        files["src/routes.rs"].contains("crate::legacy_session::from_headers(&headers)"),
        "route access must emit the legacy_session helper"
    );
}

#[test]
fn duplicate_and_unknown_kinds_are_refused() {
    let dup = app_with(&format!(
        "  legacy_session :rails8\n  legacy_session :rails8\n{HEALTH}"
    ));
    assert_eq!(err_code(&dup).as_deref(), Some("E-LEGACY-SESSION-DUP"));
    let unknown = app_with(&format!("  legacy_session :flask\n{HEALTH}"));
    assert_eq!(err_code(&unknown).as_deref(), Some("E-LEGACY-SESSION-KIND"));
    let missing = app_with(&format!("  legacy_session cookie: \"x\"\n{HEALTH}"));
    assert_eq!(err_code(&missing).as_deref(), Some("E-LEGACY-SESSION-KIND"));
}

#[test]
fn unsupported_cipher_is_refused() {
    let src = app_with(&format!(
        "  legacy_session :rails_cookie, cipher: :aes_256_cbc\n{HEALTH}"
    ));
    assert_eq!(err_code(&src).as_deref(), Some("E-LEGACY-SESSION-CIPHER"));
}

#[test]
fn invalid_configuration_is_refused() {
    for body in [
        "  legacy_session :rails8, digest: :md5\n",
        "  legacy_session :rails8, iterations: 0\n",
        "  legacy_session :rails8, iterations: 1000001\n",
        "  legacy_session :rails8, cookie: \"\"\n",
        "  legacy_session :rails8, secret_env: \"\"\n",
        "  legacy_session :rails8, salt: \"\"\n",
        "  legacy_session :laravel_sanctum, header: \"\"\n",
    ] {
        let src = app_with(&format!("{body}{HEALTH}"));
        assert_eq!(
            err_code(&src).as_deref(),
            Some("E-LEGACY-SESSION-CONFIG"),
            "expected config refusal for {body}"
        );
    }
}

const RAILS8_TESTS: &str = r##"

#[cfg(test)]
mod legacy_live_tests {
    use axum::http::HeaderMap;
    use base64::Engine as _;
    use crate::legacy_session::{from_headers, verify_rails8_cookie};

    const SECRET: &[u8] = b"legacy-secret-key-base";
    const PLAIN: &str = "eyJ1c2VyX2lkIjo0Miwicm9sZSI6ImFkbWluIn0=--3457447a3a675dd1934d33110212307082774bb30b02599c41c22b0c4c6b9abf";
    const ENV_VALID: &str = "eyJfcmFpbHMiOnsibWVzc2FnZSI6eyJ1c2VyX2lkIjo3fSwiZXhwIjo0MTAyNDQ0ODAwLCJwdXIiOiJzZXNzaW9uIn19--7ed5cf50f1749e3ac04e35c4840394910346a94c1a26d82a67bdfae05d05727b";
    const ENV_EXPIRED: &str = "eyJfcmFpbHMiOnsibWVzc2FnZSI6eyJ1c2VyX2lkIjo3fSwiZXhwIjoxLCJwdXIiOiJzZXNzaW9uIn19--9100b0d48d07113938ae80bdd28f06b83d8ebbc225ee622b71c5145995cb5f24";
    const ENV_WRONGPUR: &str = "eyJfcmFpbHMiOnsibWVzc2FnZSI6eyJ1c2VyX2lkIjo3fSwiZXhwIjo0MTAyNDQ0ODAwLCJwdXIiOiJvdGhlciJ9fQ==--346ea4eb886fcb78e28879c23f1cff1816b925bb8bb79d397d34217f03b07b90";

    fn sign_rails8(json: &str, secret: &[u8]) -> String {
        let mut key = [0u8; 64];
        ring::pbkdf2::derive(
            ring::pbkdf2::PBKDF2_HMAC_SHA256,
            std::num::NonZeroU32::new(1000).unwrap(),
            b"signed cookie",
            secret,
            &mut key,
        );
        let data = base64::engine::general_purpose::STANDARD.encode(json.as_bytes());
        let hkey = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, &key);
        let tag = ring::hmac::sign(&hkey, data.as_bytes());
        let mut hex = String::with_capacity(tag.as_ref().len() * 2);
        for b in tag.as_ref() {
            hex.push_str(&format!("{b:02x}"));
        }
        format!("{data}--{hex}")
    }

    #[test]
    fn verifies_known_answer_and_iso8601_tokens() {
        let v = verify_rails8_cookie(ENV_VALID, SECRET).unwrap();
        assert_eq!(v["user_id"].as_i64(), Some(7));
        let encoded = ENV_VALID.replace("--", "%2D%2D");
        let v = verify_rails8_cookie(&encoded, SECRET).unwrap();
        assert_eq!(v["user_id"].as_i64(), Some(7));

        let iso_future = sign_rails8(
            r#"{"_rails":{"message":{"user_id":12},"exp":"2099-12-31T23:59:59.000Z","pur":"session"}}"#,
            SECRET,
        );
        assert_eq!(verify_rails8_cookie(&iso_future, SECRET).unwrap()["user_id"].as_i64(), Some(12));

        let iso_offset = sign_rails8(
            r#"{"_rails":{"message":{"user_id":13},"exp":"2099-12-31T23:59:59+02:00","pur":"session"}}"#,
            SECRET,
        );
        assert_eq!(verify_rails8_cookie(&iso_offset, SECRET).unwrap()["user_id"].as_i64(), Some(13));

        let exp_null = sign_rails8(
            r#"{"_rails":{"message":{"user_id":14},"exp":null,"pur":"session"}}"#,
            SECRET,
        );
        assert_eq!(verify_rails8_cookie(&exp_null, SECRET).unwrap()["user_id"].as_i64(), Some(14));
    }

    #[test]
    fn refuses_tampered_wrong_secret_expired_malformed_and_purpose_bypass() {
        let mut tampered = ENV_VALID.to_string();
        tampered.pop();
        tampered.push('0');
        assert!(verify_rails8_cookie(&tampered, SECRET).is_err());
        assert!(verify_rails8_cookie(ENV_VALID, b"wrong-secret-key-base").is_err());
        assert!(verify_rails8_cookie(ENV_EXPIRED, SECRET).is_err());
        assert!(verify_rails8_cookie(ENV_WRONGPUR, SECRET).is_err());
        // Fail-closed: raw cookie without _rails MUST be rejected when PURPOSE is configured.
        assert!(verify_rails8_cookie(PLAIN, SECRET).is_err());

        let iso_expired = sign_rails8(
            r#"{"_rails":{"message":{"user_id":7},"exp":"2020-01-01T00:00:00.000Z","pur":"session"}}"#,
            SECRET,
        );
        assert!(verify_rails8_cookie(&iso_expired, SECRET).is_err());

        for bad_exp in [r#""not-a-timestamp""#, r#""2020-02-30T00:00:00Z""#, "-1", "false"] {
            let tok = sign_rails8(
                &format!(r#"{{"_rails":{{"message":{{"user_id":7}},"exp":{bad_exp},"pur":"session"}}}}"#),
                SECRET,
            );
            assert!(verify_rails8_cookie(&tok, SECRET).is_err(), "bad exp must fail closed: {bad_exp}");
        }
    }

    #[test]
    fn from_headers_reads_secret_env_and_multi_cookie_headers() {
        std::env::remove_var("LEGACY_R8_SECRET");
        let mut headers = HeaderMap::new();
        headers.append(axum::http::header::COOKIE, "other=1".parse().unwrap());
        let cookie = format!("session_id={ENV_VALID}");
        headers.append(axum::http::header::COOKIE, cookie.parse().unwrap());
        assert!(from_headers(&headers).is_none());
        std::env::set_var("LEGACY_R8_SECRET", "legacy-secret-key-base");
        let session = from_headers(&headers).expect("valid session across multi Cookie headers");
        assert_eq!(session.get_i64("user_id"), Some(7));
        assert_eq!(session.get_str("user_id"), None);
        assert_eq!(session.token_id(), None);
    }
}
"##;

const RAILS8_NO_PURPOSE_TESTS: &str = r##"

#[cfg(test)]
mod legacy_live_no_purpose_tests {
    use crate::legacy_session::verify_rails8_cookie;

    const SECRET: &[u8] = b"legacy-secret-key-base";
    const PLAIN: &str = "eyJ1c2VyX2lkIjo0Miwicm9sZSI6ImFkbWluIn0=--3457447a3a675dd1934d33110212307082774bb30b02599c41c22b0c4c6b9abf";

    #[test]
    fn accepts_plain_payload_only_when_purpose_is_omitted() {
        let v = verify_rails8_cookie(PLAIN, SECRET).unwrap();
        assert_eq!(v["user_id"].as_i64(), Some(42));
        assert_eq!(v["role"].as_str(), Some("admin"));
    }
}
"##;

#[test]
fn rails8_known_answer_under_dwarnings() {
    let src = app_with(&format!(
        "  legacy_session :rails8, secret_env: \"LEGACY_R8_SECRET\", purpose: \"session\"\n{HEALTH}"
    ));
    let ir = compile("legacy_r8.rbst", &src).unwrap();
    run_emitted(&ir, RAILS8_TESTS, "r8");

    let no_pur_src = app_with(&format!(
        "  legacy_session :rails8, secret_env: \"LEGACY_R8_NOPUR_SECRET\"\n{HEALTH}"
    ));
    let no_pur_ir = compile("legacy_r8_nopur.rbst", &no_pur_src).unwrap();
    run_emitted(&no_pur_ir, RAILS8_NO_PURPOSE_TESTS, "r8_nopur");
}

const RAILS_COOKIE_TESTS: &str = r##"

#[cfg(test)]
mod legacy_live_tests {
    use axum::http::HeaderMap;
    use base64::Engine as _;
    use crate::legacy_session::{decrypt_rails_cookie, from_headers};

    const SECRET: &[u8] = b"legacy-secret-key-base";
    const KEY_HEX: &str = "cbbae8d552a40f7aebacde7ac00a86ec6995be9ebcd97f5cf7a7d0dd2b16a8d9";
    const IV: [u8; 12] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11];
    const VALID: &str = "{\"_rails\":{\"message\":{\"user_id\":9},\"exp\":4102444800,\"pur\":\"session\"}}";
    const EXPIRED: &str = "{\"_rails\":{\"message\":{\"user_id\":9},\"exp\":1,\"pur\":\"session\"}}";
    const WRONGPUR: &str = "{\"_rails\":{\"message\":{\"user_id\":9},\"exp\":4102444800,\"pur\":\"other\"}}";

    fn hex_bytes(s: &str) -> Vec<u8> {
        let b = s.as_bytes();
        let mut out = Vec::with_capacity(b.len() / 2);
        let mut i = 0;
        while i < b.len() {
            let hi = (b[i] as char).to_digit(16).unwrap() as u8;
            let lo = (b[i + 1] as char).to_digit(16).unwrap() as u8;
            out.push((hi << 4) | lo);
            i += 2;
        }
        out
    }

    fn b64(x: &[u8]) -> String {
        base64::engine::general_purpose::STANDARD.encode(x)
    }

    fn key(key_hex: &str) -> ring::aead::LessSafeKey {
        let unbound = ring::aead::UnboundKey::new(&ring::aead::AES_256_GCM, &hex_bytes(key_hex)).unwrap();
        ring::aead::LessSafeKey::new(unbound)
    }

    fn seal(plaintext: &str, key_hex: &str) -> String {
        let k = key(key_hex);
        let nonce = ring::aead::Nonce::assume_unique_for_key(IV);
        let mut buf = plaintext.as_bytes().to_vec();
        k.seal_in_place_append_tag(nonce, ring::aead::Aad::empty(), &mut buf).unwrap();
        let (ct, tag) = buf.split_at(buf.len() - 16);
        format!("{}--{}--{}", b64(ct), b64(&IV), b64(tag))
    }

    fn url_encode(token: &str) -> String {
        token
            .replace('+', "%2B")
            .replace('/', "%2F")
            .replace('=', "%3D")
            .replace("--", "%2D%2D")
    }

    #[test]
    fn decrypts_known_answer_cookies() {
        let token = seal(VALID, KEY_HEX);
        let v = decrypt_rails_cookie(&token, SECRET).unwrap();
        assert_eq!(v["user_id"].as_i64(), Some(9));
        let encoded = url_encode(&token);
        let v = decrypt_rails_cookie(&encoded, SECRET).unwrap();
        assert_eq!(v["user_id"].as_i64(), Some(9));
        let iso_ok = seal(
            "{\"_rails\":{\"message\":{\"user_id\":15},\"exp\":\"2099-12-31T23:59:59+00:00\",\"pur\":\"session\"}}",
            KEY_HEX,
        );
        assert_eq!(decrypt_rails_cookie(&iso_ok, SECRET).unwrap()["user_id"].as_i64(), Some(15));
    }

    #[test]
    fn refuses_tampered_wrong_key_bad_iv_expiry_and_purpose_bypass() {
        let token = seal(VALID, KEY_HEX);
        let parts: Vec<&str> = token.split("--").collect();
        let mut tag = base64::engine::general_purpose::STANDARD.decode(parts[2]).unwrap();
        tag[0] ^= 0x01;
        let tampered = format!("{}--{}--{}", parts[0], parts[1], b64(&tag));
        assert!(decrypt_rails_cookie(&tampered, SECRET).is_err());
        assert!(decrypt_rails_cookie(&token, b"wrong-secret-key-base").is_err());

        let k = key(KEY_HEX);
        let nonce = ring::aead::Nonce::assume_unique_for_key(IV);
        let mut buf = VALID.as_bytes().to_vec();
        k.seal_in_place_append_tag(nonce, ring::aead::Aad::empty(), &mut buf).unwrap();
        let (ct, tag) = buf.split_at(buf.len() - 16);
        let bad_iv = format!("{}--{}--{}", b64(ct), b64(&[0u8; 8]), b64(tag));
        assert!(decrypt_rails_cookie(&bad_iv, SECRET).is_err());

        assert!(decrypt_rails_cookie(&seal(EXPIRED, KEY_HEX), SECRET).is_err());
        assert!(decrypt_rails_cookie(&seal(WRONGPUR, KEY_HEX), SECRET).is_err());
        // Raw cookie without _rails MUST fail closed when PURPOSE is set.
        let plain = seal("{\"user_id\":11}", KEY_HEX);
        assert!(decrypt_rails_cookie(&plain, SECRET).is_err());
        let iso_exp = seal(
            "{\"_rails\":{\"message\":{\"user_id\":9},\"exp\":\"2020-01-01T00:00:00.000Z\",\"pur\":\"session\"}}",
            KEY_HEX,
        );
        assert!(decrypt_rails_cookie(&iso_exp, SECRET).is_err());
        let bad_exp = seal(
            "{\"_rails\":{\"message\":{\"user_id\":9},\"exp\":\"garbage\",\"pur\":\"session\"}}",
            KEY_HEX,
        );
        assert!(decrypt_rails_cookie(&bad_exp, SECRET).is_err());
    }

    #[test]
    fn from_headers_reads_cookie_env() {
        std::env::remove_var("LEGACY_RC_SECRET");
        let token = seal(VALID, KEY_HEX);
        let mut headers = HeaderMap::new();
        let cookie = format!("_app_session={token}");
        headers.insert(axum::http::header::COOKIE, cookie.parse().unwrap());
        assert!(from_headers(&headers).is_none());
        std::env::set_var("LEGACY_RC_SECRET", "legacy-secret-key-base");
        let session = from_headers(&headers).expect("valid session");
        assert_eq!(session.get_i64("user_id"), Some(9));
    }
}
"##;

#[test]
fn rails_cookie_known_answer_under_dwarnings() {
    let src = app_with(&format!(
        "  legacy_session :rails_cookie, secret_env: \"LEGACY_RC_SECRET\", purpose: \"session\"\n{HEALTH}"
    ));
    let ir = compile("legacy_rc.rbst", &src).unwrap();
    run_emitted(&ir, RAILS_COOKIE_TESTS, "rc");
}

const SANCTUM_TESTS: &str = r##"

#[cfg(test)]
mod legacy_live_tests {
    use axum::http::{HeaderMap, HeaderValue};
    use crate::legacy_session::{from_headers, parse_sanctum_bearer};

    const TOKEN_HASH: &str = "ea5add57437cbf20af59034d7ed17968dcc56767b41965fcc5b376d45db8b4a3";

    #[test]
    fn parses_known_answer_token() {
        for hdr in [
            "Bearer 42|my-secret-token",
            "bearer 42|my-secret-token",
            "BEARER 42|my-secret-token",
        ] {
            let t = parse_sanctum_bearer(hdr).unwrap();
            assert_eq!(t.id, 42);
            assert_eq!(t.token_hash, TOKEN_HASH);
            assert_eq!(t.token_hash.len(), 64);
        }
    }

    #[test]
    fn refuses_malformed_tokens() {
        for bad in [
            "Basic abc",
            "Bearer ",
            "Bearer nope",
            "Bearer abc|secret",
            "Bearer 42|",
            "Bearer 0|secret",
            "Bearer -1|secret",
            "Bearer  42 |secret",
            "Bearer 42|bad token",
            "Bearer 42|bad\ttoken",
        ] {
            assert!(parse_sanctum_bearer(bad).is_none(), "must reject: {bad}");
        }
    }

    #[test]
    fn from_headers_exposes_token_identity() {
        let mut headers = HeaderMap::new();
        headers.insert(
            axum::http::header::AUTHORIZATION,
            HeaderValue::from_static("Bearer 42|my-secret-token"),
        );
        let session = from_headers(&headers).unwrap();
        assert_eq!(session.token_id(), Some(42));
        assert_eq!(session.token_hash(), Some(TOKEN_HASH));
        assert_eq!(session.get_str("user_id"), None);
        assert_eq!(session.raw().as_object().map(|m| m.len()), Some(0));
    }
}
"##;

#[test]
fn laravel_sanctum_known_answer_under_dwarnings() {
    let src = app_with(&format!("  legacy_session :laravel_sanctum\n{HEALTH}"));
    let ir = compile("legacy_sanctum.rbst", &src).unwrap();
    run_emitted(&ir, SANCTUM_TESTS, "sanctum");
}
