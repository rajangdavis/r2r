use r2r_axum::{compile, emit_files};
use std::path::PathBuf;
use crate::common;
use std::sync::atomic::{AtomicU64, Ordering};

fn make_temp_dir(prefix: &str) -> PathBuf {
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let id = SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("r2r_axum_auth_e2e_{prefix}_{}_{}", std::process::id(), id));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn plain_app_without_auth_or_credentials_emits_zero_auth_files_or_crypto_deps() {
    let src = r##"
application "plain_no_auth", version: "0.1.0" do
  set :rust, :none
  get "/health" do
    render plain: "ok"
  end
end
"##;
    let ir = compile("plain_no_auth.rbst", src).unwrap();
    let files = emit_files(&ir);
    assert!(!files.contains_key("src/auth.rs"));
    assert!(!files.contains_key("src/auth_crypto.rs"));
    assert!(!files.contains_key("src/credentials.rs"));
    let cargo = &files["Cargo.toml"];
    assert!(!cargo.contains("ring"), "unexpected ring dep: {cargo}");
    assert!(!cargo.contains("base64"), "unexpected base64 dep: {cargo}");
    assert!(!cargo.contains("subtle"), "unexpected subtle dep: {cargo}");
    assert!(!cargo.contains("zeroize"), "unexpected zeroize dep: {cargo}");
    assert!(!cargo.contains("argon2"), "unexpected argon2 dep: {cargo}");
    let lock = files.get("Cargo.lock").expect("vetted Cargo.lock must still be emitted");
    assert!(!lock.contains("name = \"argon2\""), "Cargo.lock must stay clean for plain apps");
    assert!(!lock.contains("name = \"ring\""), "Cargo.lock must stay clean for plain apps");
    assert!(!lock.contains("name = \"base64\""), "Cargo.lock must stay clean for plain apps");
    assert!(!lock.contains("name = \"subtle\""), "Cargo.lock must stay clean for plain apps");
    assert!(!lock.contains("name = \"zeroize\""), "Cargo.lock must stay clean for plain apps");
}

#[test]
fn fips_strict_app_emits_fips_constant_and_pbkdf2_default_path() {
    let src = r##"
application "fips_auth", version: "0.1.0" do
  set :fips, :strict
  auth do
    scope :read, bit: 0
  end
  get "/ping", require_auth: true do
    render plain: "ok"
  end
end
"##;
    let ir = compile("fips_auth.rbst", src).unwrap();
    assert!(ir.fips_strict);
    let files = emit_files(&ir);
    assert!(files["src/auth_crypto.rs"].contains("pub const FIPS_STRICT: bool = true;"));
    assert!(files["src/auth_crypto.rs"].contains("hash_password_pbkdf2(password.as_bytes(), &salt, 600_000)"));
    assert!(files["src/auth_crypto.rs"].contains("#![forbid(unsafe_code)]"));
    assert!(files["src/auth.rs"].contains("#![forbid(unsafe_code)]"));
}

#[test]
fn full_stack_auth_crypto_oauth2_passkey_credentials_live_locked_offline_e2e() {
    let dir = make_temp_dir("full_auth");
    let app_src = r##"
application "sokuryu_auth_e2e", version: "0.1.0" do
  set :rust, :none
  use_layer :method_override

  auth do
    kernel :auth_core, over: :direct
    principal :user, id: :i64, claims: [:email]
    scope :read, bit: 0
    scope :write, bit: 1
    scope :admin, bit: 2
    role :viewer, scopes: [:read]
    role :editor, scopes: [:read, :write]
    key_epoch current: 3, accept_previous: true, secret_env: "E2E_AUTH_SECRET"
    token_ttl 900
    rate_limit burst: 4, refill_per_sec: 1
    oauth2 resource: "https://api.sokuryu.test", issuer: "https://auth.sokuryu.test", pkce: :s256, authorize_path: "/oauth/authorize", token_path: "/oauth/token"
    passkey rp_id: "sokuryu.test", origin: "https://sokuryu.test"
    audit :jsonl
  end

  credentials path: "config/credentials.yml.enc", key_env: "E2E_MASTER_KEY", key_file: "config/master.key"
  env :max_conn, env: "E2E_MAX_CONN", required: true, type: :int
  secret :api_hmac_key, env: "E2E_API_HMAC_KEY"

  get "/public" do
    render plain: "public-ok"
  end

  get "/articles", require_auth: true, require_scope: :read, pack: :editorial do
    render json: { sub: current_principal.sub, role: current_principal.role, stripe_ok: Crypto.ct_eq(credentials.fetch("stripe.api_key"), "sk_live_http_42") }
  end

  post "/articles", require_scope: [:read, :write], require_role: :editor, pack: :editorial do
    render json: { created_by: current_principal.sub, pack: current_principal.pack }
  end
end
"##;
    let ir = compile("sokuryu_auth_e2e.rbst", app_src).unwrap();
    let mut files = emit_files(&ir);

    assert!(files.contains_key("src/auth.rs"));
    assert!(files.contains_key("src/auth_crypto.rs"));
    assert!(files.contains_key("src/credentials.rs"));
    let lock = files.get("Cargo.lock").expect("Cargo.lock must be emitted");
    assert!(files["Cargo.toml"].contains("argon2 = \"0.5\""));
    assert!(lock.contains("name = \"argon2\"\nversion = \"0.5.3\""));
    assert!(files["src/auth_crypto.rs"].contains("argon2::"));
    assert!(!files["src/auth_crypto.rs"].contains("BLAKE2B_IV"));
    assert!(!files["src/auth_crypto.rs"].contains("BLAKE2B_SIGMA"));
    assert!(files["Cargo.toml"].contains("ring ="));
    assert!(files["Cargo.toml"].contains("base64 ="));
    assert!(files["Cargo.toml"].contains("subtle ="));
    assert!(files["Cargo.toml"].contains("zeroize ="));
    assert!(files["src/main.rs"].contains("credentials::init_settings_fail_closed()"));
    assert!(files["src/main.rs"].contains("credentials::init_credentials()"));
    assert!(files["src/main.rs"].contains("auth::init_auth()"));
    assert!(files["src/routes.rs"].contains("/.well-known/oauth-protected-resource"));
    assert!(files["src/routes.rs"].contains("/.well-known/oauth-authorization-server"));
    assert!(files["src/routes.rs"].contains("crate::auth::authorize_http_request"));
    assert!(files["src/credentials.rs"].contains("#![forbid(unsafe_code)]"));

    // Inject live E2E test suite into generated src/main.rs
    files.get_mut("src/main.rs").unwrap().push_str(E2E_AUTH_TESTS);

    let out_dir = dir.join("out");
    for (rel, content) in &files {
        let full = out_dir.join(rel);
        if let Some(p) = full.parent() {
            std::fs::create_dir_all(p).unwrap();
        }
        std::fs::write(full, content).unwrap();
    }

    let target_dir = common::shared_emitted_target_dir();
    let test_out = common::run_cargo_offline_first(
        &["test", "--locked"],
        &out_dir.join("Cargo.toml"),
        Some(&target_dir),
        true,
    );
    assert!(
        test_out.status.success(),
        "Emitted auth crate failed RUSTFLAGS=-Dwarnings cargo test --locked:\nSTDOUT:\n{}\nSTDERR:\n{}",
        String::from_utf8_lossy(&test_out.stdout),
        String::from_utf8_lossy(&test_out.stderr),
    );
    let _ = std::fs::remove_dir_all(&dir);
}

const E2E_AUTH_TESTS: &str = r##"
#[cfg(test)]
mod auth_e2e {
    use super::*;
    use axum::http::{Request, StatusCode};
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
    use ring::digest::{digest, SHA256};
    use ring::rand::SystemRandom;
    use ring::signature::{EcdsaKeyPair, Ed25519KeyPair, KeyPair, ECDSA_P256_SHA256_ASN1_SIGNING};
    use tower::ServiceExt as _;

    const SECRET: &[u8] = b"sokuryu-auth-e2e-master-secret-key-0123456789abcdef";
    const CRED_MASTER: &[u8] = b"sokuryu-credentials-master-key-0123456789abcdef0123";

    fn hex_lower(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    async fn body_text(res: axum::response::Response) -> String {
        let bytes = axum::body::to_bytes(res.into_body(), 1024 * 1024).await.unwrap();
        String::from_utf8(bytes.to_vec()).unwrap()
    }

    fn now_secs() -> u64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs()
    }

    #[test]
    fn rfc9106_argon2id_official_vector_and_password_hashing() {
        // Official RFC 9106 Section 5.3 Argon2id test vector:
        // p=4, T=32, m=32, t=3, v=0x13, P=0x01*32, S=0x02*16, K=0x03*8, X=0x04*12
        let tag = auth::argon2id_raw(
            &[0x01u8; 32],
            &[0x02u8; 16],
            &[0x03u8; 8],
            &[0x04u8; 12],
            32,
            3,
            4,
            32,
        )
        .unwrap();
        assert_eq!(
            hex_lower(&tag),
            "0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659",
            "RFC 9106 Section 5.3 Argon2id test vector mismatch!"
        );

        // PHC Argon2id round-trip
        let phc = auth::hash_password(b"correct horse battery", b"0123456789abcdef", 64, 2, 1).unwrap();
        assert!(phc.starts_with("$argon2id$v=19$m=64,t=2,p=1$"));
        assert!(auth::verify_password(b"correct horse battery", &phc));
        assert!(!auth::verify_password(b"wrong password", &phc));

        // Default CSPRNG password hash
        let def = auth::hash_password_default("sokuryu-default-pw").unwrap();
        assert!(def.starts_with("$argon2id$v=19$m=19456,t=2,p=1$"));
        assert!(auth::verify_password(b"sokuryu-default-pw", &def));
        assert!(!auth::verify_password(b"nope", &def));

        // Invalid Argon2id parameter rejection
        assert!(auth::argon2id_raw(b"pw", b"short", &[], &[], 32, 3, 4, 32).is_err());
        assert!(auth::argon2id_raw(b"pw", b"0123456789abcdef", &[], &[], 32, 3, 0, 32).is_err());
        assert!(auth::argon2id_raw(b"pw", b"0123456789abcdef", &[], &[], 32, 0, 4, 32).is_err());
        assert!(auth::argon2id_raw(b"pw", b"0123456789abcdef", &[], &[], 16, 3, 4, 32).is_err());
        assert!(auth::argon2id_raw(b"pw", b"0123456789abcdef", &[], &[], 32, 3, 4, 3).is_err());

        // FIPS PBKDF2-SHA256 PHC round-trip
        let fips_phc = auth::hash_password_pbkdf2(b"fips-pw", b"0123456789abcdef", 10_000).unwrap();
        assert!(fips_phc.starts_with("$pbkdf2-sha256$i=10000$"));
        assert!(auth::verify_password(b"fips-pw", &fips_phc));
        assert!(!auth::verify_password(b"bad-fips-pw", &fips_phc));
    }

    #[test]
    fn webauthn_passkey_es256_and_ed25519_verification() {
        let rng = SystemRandom::new();
        let challenge = auth::generate_passkey_challenge().unwrap();
        assert!(challenge.len() >= 43);
        let rp_id = auth::PASSKEY_RP_ID.unwrap();
        let origin = auth::PASSKEY_ORIGIN.unwrap();

        let client_data_json = serde_json::json!({
            "type": "webauthn.get",
            "challenge": challenge,
            "origin": origin,
        })
        .to_string()
        .into_bytes();

        let make_auth_data = |rp: &str, flags: u8, count: u32| -> Vec<u8> {
            let mut ad = Vec::with_capacity(37);
            ad.extend_from_slice(digest(&SHA256, rp.as_bytes()).as_ref());
            ad.push(flags);
            ad.extend_from_slice(&count.to_be_bytes());
            ad
        };

        // 1. ES256 (P-256) Passkey
        let p256_doc = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).unwrap();
        let p256_kp = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, p256_doc.as_ref(), &rng).unwrap();
        let p256_pub = auth::PasskeyPublicKey::Es256Uncompressed(p256_kp.public_key().as_ref().to_vec());
        let ad1 = make_auth_data(rp_id, 0x01, 2);
        let mut msg1 = ad1.clone();
        msg1.extend_from_slice(digest(&SHA256, &client_data_json).as_ref());
        let sig1 = p256_kp.sign(&rng, &msg1).unwrap();
        let assertion1 = auth::PasskeyAssertion {
            client_data_json: client_data_json.clone(),
            authenticator_data: ad1,
            signature: sig1.as_ref().to_vec(),
        };
        assert_eq!(auth::verify_passkey_assertion(&assertion1, &challenge, origin, rp_id, &p256_pub, 1), Ok(2));
        // Wrong origin fails
        assert!(auth::verify_passkey_assertion(&assertion1, &challenge, "https://evil.test", rp_id, &p256_pub, 1).is_err());
        // Wrong challenge fails
        assert!(auth::verify_passkey_assertion(&assertion1, "wrong-challenge", origin, rp_id, &p256_pub, 1).is_err());
        // Non-increasing signCount fails (prev=2, new=2)
        assert!(auth::verify_passkey_assertion(&assertion1, &challenge, origin, rp_id, &p256_pub, 2).is_err());
        // Tampered signature fails
        let mut bad_sig = assertion1.clone();
        let last_idx = bad_sig.signature.len() - 1;
        bad_sig.signature[last_idx] ^= 0xff;
        assert!(auth::verify_passkey_assertion(&bad_sig, &challenge, origin, rp_id, &p256_pub, 1).is_err());

        // 2. Ed25519 Passkey
        let ed_doc = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
        let ed_kp = Ed25519KeyPair::from_pkcs8(ed_doc.as_ref()).unwrap();
        let ed_pub = auth::PasskeyPublicKey::Ed25519(ed_kp.public_key().as_ref().to_vec());
        let ad2 = make_auth_data(rp_id, 0x05, 7);
        let mut msg2 = ad2.clone();
        msg2.extend_from_slice(digest(&SHA256, &client_data_json).as_ref());
        let sig2 = ed_kp.sign(&msg2);
        let assertion2 = auth::PasskeyAssertion {
            client_data_json,
            authenticator_data: ad2,
            signature: sig2.as_ref().to_vec(),
        };
        assert_eq!(auth::verify_passkey_assertion(&assertion2, &challenge, origin, rp_id, &ed_pub, 5), Ok(7));
    }

    #[test]
    fn credentials_aead_roundtrip_tamper_and_fail_closed_settings() {
        let yaml = "stripe:\n  api_key: sk_live_e2e_999\n  webhook:\n    secret: \"whsec_xyz\"\n";
        let enc = credentials::encrypt_credentials_bytes(CRED_MASTER, yaml.as_bytes()).unwrap();
        let dec = credentials::decrypt_credentials_bytes(CRED_MASTER, &enc).unwrap();
        assert_eq!(dec, yaml.as_bytes());
        let store = credentials::CredentialsStore::from_encrypted_bytes(CRED_MASTER, &enc).unwrap();
        assert_eq!(store.fetch("stripe.api_key"), Some("sk_live_e2e_999"));
        assert_eq!(store.fetch("stripe.webhook.secret"), Some("whsec_xyz"));
        assert!(store.require("stripe.missing").is_err());

        // Tampered ciphertext must fail authentication tag verification
        let mut tampered = enc.clone();
        let pos = tampered.len() / 2;
        tampered[pos] = if tampered[pos] == b'A' { b'B' } else { b'A' };
        assert!(credentials::decrypt_credentials_bytes(CRED_MASTER, &tampered).is_err());

        // Fail-closed env/secret validation
        std::env::remove_var("E2E_MAX_CONN");
        std::env::remove_var("E2E_API_HMAC_KEY");
        let err = credentials::init_settings_fail_closed().unwrap_err();
        assert!(err.contains("E2E_MAX_CONN") || err.contains("E2E_API_HMAC_KEY"));

        std::env::set_var("E2E_MAX_CONN", "not-an-int");
        std::env::set_var("E2E_API_HMAC_KEY", "super-secret-value-never-logged");
        let bad_int = credentials::init_settings_fail_closed().unwrap_err();
        assert!(bad_int.contains("E2E_MAX_CONN"));
        assert!(!bad_int.contains("super-secret-value-never-logged"));

        std::env::set_var("E2E_MAX_CONN", "16");
        assert!(credentials::init_settings_fail_closed().is_ok());
    }

    #[tokio::test]
    async fn live_http_oauth2_pkce_rbac_epoch_revocation_and_rate_limit_e2e() {
        auth::init_auth_from_bytes(SECRET).unwrap();
        auth::clear_revoked_jtis();
        auth::reset_rate_limits();

        let yaml = "stripe:\n  api_key: sk_live_http_42\n";
        let enc = credentials::encrypt_credentials_bytes(CRED_MASTER, yaml.as_bytes()).unwrap();
        credentials::init_credentials_from_bytes(CRED_MASTER, &enc).unwrap();

        // 1. Public route works without auth
        let r_pub = routes::router()
            .oneshot(Request::builder().uri("/public").body(axum::body::Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(r_pub.status(), StatusCode::OK);
        assert_eq!(body_text(r_pub).await, "public-ok");

        // 2. RFC 9728 Protected Resource Metadata & RFC 8414 Authorization Server Metadata
        let r_pr = routes::router()
            .oneshot(Request::builder().uri("/.well-known/oauth-protected-resource").body(axum::body::Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(r_pr.status(), StatusCode::OK);
        let pr: serde_json::Value = serde_json::from_str(&body_text(r_pr).await).unwrap();
        assert_eq!(pr["resource"], "https://api.sokuryu.test");
        assert_eq!(pr["authorization_servers"][0], "https://auth.sokuryu.test");

        let r_as = routes::router()
            .oneshot(Request::builder().uri("/.well-known/oauth-authorization-server").body(axum::body::Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(r_as.status(), StatusCode::OK);
        let as_meta: serde_json::Value = serde_json::from_str(&body_text(r_as).await).unwrap();
        assert_eq!(as_meta["issuer"], "https://auth.sokuryu.test");
        assert_eq!(as_meta["authorization_endpoint"], "https://auth.sokuryu.test/oauth/authorize");
        assert_eq!(as_meta["token_endpoint"], "https://auth.sokuryu.test/oauth/token");
        assert_eq!(as_meta["code_challenge_methods_supported"][0], "S256");

        // 3. OAuth 2.1 PKCE S256 authorize -> token exchange (hardened: auth, allowlist, state encode, no param escalation)
        auth::clear_oauth_clients();
        auth::register_oauth_client("cli-1", &["https://app.sokuryu.test/cb"]).unwrap();
        let verifier = "sokuryu_pkce_verifier_0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ";
        let challenge = URL_SAFE_NO_PAD.encode(digest(&SHA256, verifier.as_bytes()).as_ref());
        assert!(auth::verify_pkce_s256(verifier, &challenge));
        assert!(!auth::verify_pkce_s256("too-short", &challenge));

        let alice_claims = auth::SokuryuTokenClaims {
            sub: "alice".into(),
            role: "editor".into(),
            scopes: auth::SCOPE_READ | auth::SCOPE_WRITE,
            epoch: 3,
            exp: now_secs() + 600,
            jti: "jti-alice-session-secret".into(),
            pack: Some("editorial".into()),
        };
        let alice_dbg = format!("{alice_claims:?}");
        assert!(alice_dbg.contains("[REDACTED]"), "SokuryuTokenClaims Debug must redact jti: {alice_dbg}");
        assert!(!alice_dbg.contains("jti-alice-session-secret"), "SokuryuTokenClaims Debug leaked jti: {alice_dbg}");
        let alice_sess_tok = auth::mint_sokuryu_token(&alice_claims).unwrap();

        let auth_uri = format!(
            "/oauth/authorize?response_type=code&client_id=cli-1&redirect_uri=https://app.sokuryu.test/cb&code_challenge={challenge}&code_challenge_method=S256&scope=read%20write&state=a%20b%26c%3Dd"
        );
        // 3a. Unauthenticated /oauth/authorize -> 401
        let r_unauth_oauth = routes::router()
            .oneshot(Request::builder().uri(&auth_uri).body(axum::body::Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(r_unauth_oauth.status(), StatusCode::UNAUTHORIZED);

        // 3b. Low-privilege user cannot escalate via ?role=editor&sub=alice&pack=editorial&scope=read%20write
        let bob_tok = auth::mint_sokuryu_token(&auth::SokuryuTokenClaims {
            sub: "bob-oauth".into(),
            role: "viewer".into(),
            scopes: auth::SCOPE_READ,
            epoch: 3,
            exp: now_secs() + 600,
            jti: "jti-bob-oauth".into(),
            pack: None,
        })
        .unwrap();
        let escal_scope_uri = format!(
            "/oauth/authorize?response_type=code&client_id=cli-1&redirect_uri=https://app.sokuryu.test/cb&code_challenge={challenge}&code_challenge_method=S256&scope=read%20write&role=editor&sub=alice&pack=editorial"
        );
        let r_escal_scope = routes::router()
            .oneshot(
                Request::builder()
                    .uri(&escal_scope_uri)
                    .header("authorization", format!("Bearer {bob_tok}"))
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_escal_scope.status(), StatusCode::BAD_REQUEST);

        let escal_param_uri = format!(
            "/oauth/authorize?response_type=code&client_id=cli-1&redirect_uri=https://app.sokuryu.test/cb&code_challenge={challenge}&code_challenge_method=S256&role=editor&sub=alice&pack=editorial"
        );
        let r_escal_param = routes::router()
            .oneshot(
                Request::builder()
                    .uri(&escal_param_uri)
                    .header("authorization", format!("Bearer {bob_tok}"))
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_escal_param.status(), StatusCode::FOUND);
        let bob_code = serde_json::from_str::<serde_json::Value>(&body_text(r_escal_param).await).unwrap()["code"]
            .as_str()
            .unwrap()
            .to_string();
        let r_bob_tok = routes::router()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/oauth/token")
                    .header("content-type", "application/x-www-form-urlencoded")
                    .body(axum::body::Body::from(format!(
                        "grant_type=authorization_code&code={bob_code}&client_id=cli-1&redirect_uri=https%3A%2F%2Fapp.sokuryu.test%2Fcb&code_verifier={verifier}"
                    )))
                    .unwrap(),
            )
            .await
            .unwrap();
        let bob_exchanged = serde_json::from_str::<serde_json::Value>(&body_text(r_bob_tok).await).unwrap()["access_token"]
            .as_str()
            .unwrap()
            .to_string();
        let bob_verified = auth::verify_sokuryu_token(&bob_exchanged).unwrap();
        assert_eq!(bob_verified.sub, "bob-oauth");
        assert_eq!(bob_verified.role, "viewer");
        assert_eq!(bob_verified.scopes, auth::SCOPE_READ);
        assert_eq!(bob_verified.pack, None);

        // 3c. Unknown client_id, open redirect, non-HTTP(S) URI, and CRLF state rejected -> 400
        for bad_uri in [
            format!("/oauth/authorize?response_type=code&client_id=evil-cli&redirect_uri=https://app.sokuryu.test/cb&code_challenge={challenge}&code_challenge_method=S256"),
            format!("/oauth/authorize?response_type=code&client_id=cli-1&redirect_uri=https://evil.example/steal&code_challenge={challenge}&code_challenge_method=S256"),
            format!("/oauth/authorize?response_type=code&client_id=cli-1&redirect_uri=javascript:alert(1)&code_challenge={challenge}&code_challenge_method=S256"),
            format!("/oauth/authorize?response_type=code&client_id=cli-1&redirect_uri=https://app.sokuryu.test/cb&code_challenge={challenge}&code_challenge_method=S256&state=ok%0d%0aSet-Cookie:%20evil=1"),
        ] {
            let r_bad = routes::router()
                .oneshot(
                    Request::builder()
                        .uri(&bad_uri)
                        .header("authorization", format!("Bearer {alice_sess_tok}"))
                        .body(axum::body::Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(r_bad.status(), StatusCode::BAD_REQUEST, "expected 400 for {bad_uri}");
        }
        auth::reset_rate_limits();

        // 3d. Valid authenticated authorize -> 302 with percent-encoded state in Location
        let r_auth = routes::router()
            .oneshot(
                Request::builder()
                    .uri(&auth_uri)
                    .header("authorization", format!("Bearer {alice_sess_tok}"))
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_auth.status(), StatusCode::FOUND);
        let loc_hdr = r_auth.headers().get(axum::http::header::LOCATION).unwrap().to_str().unwrap().to_string();
        assert!(loc_hdr.contains("&state=a%20b%26c%3Dd"), "state must be percent-encoded in Location: {loc_hdr}");
        let auth_json: serde_json::Value = serde_json::from_str(&body_text(r_auth).await).unwrap();
        let code1 = auth_json["code"].as_str().unwrap().to_string();

        // Issue a second code to test wrong verifier rejection
        let r_auth2 = routes::router()
            .oneshot(
                Request::builder()
                    .uri(&auth_uri)
                    .header("authorization", format!("Bearer {alice_sess_tok}"))
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let code2 = serde_json::from_str::<serde_json::Value>(&body_text(r_auth2).await).unwrap()["code"]
            .as_str()
            .unwrap()
            .to_string();
        auth::reset_rate_limits();
        let r_bad_tok = routes::router()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/oauth/token")
                    .header("content-type", "application/x-www-form-urlencoded")
                    .body(axum::body::Body::from(format!(
                        "grant_type=authorization_code&code={code2}&client_id=cli-1&redirect_uri=https%3A%2F%2Fapp.sokuryu.test%2Fcb&code_verifier=wrong_verifier_0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"
                    )))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_bad_tok.status(), StatusCode::BAD_REQUEST);

        // Exchange valid code1 with valid verifier -> mints signed sokuryu1.* token
        let r_tok = routes::router()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/oauth/token")
                    .header("content-type", "application/x-www-form-urlencoded")
                    .body(axum::body::Body::from(format!(
                        "grant_type=authorization_code&code={code1}&client_id=cli-1&redirect_uri=https%3A%2F%2Fapp.sokuryu.test%2Fcb&code_verifier={verifier}"
                    )))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_tok.status(), StatusCode::OK);
        let tok_json: serde_json::Value = serde_json::from_str(&body_text(r_tok).await).unwrap();
        let editor_tok = tok_json["access_token"].as_str().unwrap().to_string();
        assert!(editor_tok.starts_with("sokuryu1."));

        // 4. Protected route: missing token -> 401 + WWW-Authenticate resource_metadata
        let r_unauth = routes::router()
            .oneshot(Request::builder().uri("/articles").body(axum::body::Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(r_unauth.status(), StatusCode::UNAUTHORIZED);
        let www = r_unauth.headers().get(axum::http::header::WWW_AUTHENTICATE).unwrap().to_str().unwrap();
        assert!(www.contains("resource_metadata=\"https://api.sokuryu.test/.well-known/oauth-protected-resource\""));

        // 5. Valid editor token with matching pack -> 200 on GET and POST /articles
        let r_get = routes::router()
            .oneshot(
                Request::builder()
                    .uri("/articles")
                    .header("authorization", format!("Bearer {editor_tok}"))
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_get.status(), StatusCode::OK);
        let get_json: serde_json::Value = serde_json::from_str(&body_text(r_get).await).unwrap();
        assert_eq!(get_json["sub"], "alice");
        assert_eq!(get_json["role"], "editor");
        assert_eq!(get_json["stripe_ok"], true);

        let r_post = routes::router()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/articles")
                    .header("authorization", format!("Bearer {editor_tok}"))
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_post.status(), StatusCode::OK);

        // 6. Viewer token (read-only) on POST /articles -> 403 + insufficient_scope
        let viewer_tok = auth::mint_sokuryu_token(&auth::SokuryuTokenClaims {
            sub: "bob".into(),
            role: "viewer".into(),
            scopes: auth::SCOPE_READ,
            epoch: 3,
            exp: now_secs() + 600,
            jti: "jti-viewer-1".into(),
            pack: Some("editorial".into()),
        })
        .unwrap();
        let r_forbid_scope = routes::router()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/articles")
                    .header("authorization", format!("Bearer {viewer_tok}"))
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_forbid_scope.status(), StatusCode::FORBIDDEN);
        let www_f = r_forbid_scope.headers().get(axum::http::header::WWW_AUTHENTICATE).unwrap().to_str().unwrap();
        assert!(www_f.contains("insufficient_scope"));

        // 7. Wrong pack -> 403
        let wrong_pack_tok = auth::mint_sokuryu_token(&auth::SokuryuTokenClaims {
            sub: "carol".into(),
            role: "editor".into(),
            scopes: auth::SCOPE_READ | auth::SCOPE_WRITE,
            epoch: 3,
            exp: now_secs() + 600,
            jti: "jti-pack-1".into(),
            pack: Some("billing".into()),
        })
        .unwrap();
        let r_wrong_pack = routes::router()
            .oneshot(
                Request::builder()
                    .uri("/articles")
                    .header("authorization", format!("Bearer {wrong_pack_tok}"))
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_wrong_pack.status(), StatusCode::FORBIDDEN);

        // 8. Key epoch rotation: previous epoch (2) accepted; epoch - 2 (1) rejected
        let prev_epoch_tok = auth::mint_sokuryu_token(&auth::SokuryuTokenClaims {
            sub: "dave".into(),
            role: "editor".into(),
            scopes: auth::SCOPE_READ,
            epoch: 2,
            exp: now_secs() + 600,
            jti: "jti-ep2".into(),
            pack: Some("editorial".into()),
        })
        .unwrap();
        let r_ep2 = routes::router()
            .oneshot(
                Request::builder()
                    .uri("/articles")
                    .header("authorization", format!("Bearer {prev_epoch_tok}"))
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_ep2.status(), StatusCode::OK);

        let old_epoch_tok = auth::mint_sokuryu_token(&auth::SokuryuTokenClaims {
            sub: "dave".into(),
            role: "editor".into(),
            scopes: auth::SCOPE_READ,
            epoch: 1,
            exp: now_secs() + 600,
            jti: "jti-ep1".into(),
            pack: Some("editorial".into()),
        })
        .unwrap();
        let r_ep1 = routes::router()
            .oneshot(
                Request::builder()
                    .uri("/articles")
                    .header("authorization", format!("Bearer {old_epoch_tok}"))
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_ep1.status(), StatusCode::UNAUTHORIZED);

        // 9. JTI revocation -> 401
        auth::revoke_jti("jti-ep2");
        let r_rev = routes::router()
            .oneshot(
                Request::builder()
                    .uri("/articles")
                    .header("authorization", format!("Bearer {prev_epoch_tok}"))
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_rev.status(), StatusCode::UNAUTHORIZED);

        // 10. Token-bucket rate limit burst (burst = 4 -> 5th request returns 429)
        auth::reset_rate_limits();
        let rl_tok = auth::mint_sokuryu_token(&auth::SokuryuTokenClaims {
            sub: "burst-user".into(),
            role: "editor".into(),
            scopes: auth::SCOPE_READ,
            epoch: 3,
            exp: now_secs() + 600,
            jti: "jti-rl-1".into(),
            pack: Some("editorial".into()),
        })
        .unwrap();
        for _ in 0..4 {
            let r = routes::router()
                .oneshot(
                    Request::builder()
                        .uri("/articles")
                        .header("authorization", format!("Bearer {rl_tok}"))
                        .body(axum::body::Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(r.status(), StatusCode::OK);
        }
        let r_429 = routes::router()
            .oneshot(
                Request::builder()
                    .uri("/articles")
                    .header("authorization", format!("Bearer {rl_tok}"))
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_429.status(), StatusCode::TOO_MANY_REQUESTS);

        // 11. Audit JSONL record never contains raw token/secret
        let audit_line = auth::format_audit_record(None, "read", Some("editorial"), "GET /articles", "deny", "missing_token");
        assert!(audit_line.contains("\"surface\":\"http\""));
        assert!(!audit_line.contains(&editor_tok));
        assert!(!audit_line.contains("sokuryu-auth-e2e-master-secret"));
    }
}
"##;
