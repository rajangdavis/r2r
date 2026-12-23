//! T7C wiring tests: on-demand emission, DSL refusal, CSRF exemption, live compile + crypto round-trips.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

fn compile_ok(src: &str) -> crate::ir::AxumIr {
    crate::compile("t7c.rbst", src).expect("T7C spec should compile")
}
fn compile_err(src: &str) -> String {
    crate::compile("t7c.rbst", src).unwrap_err().to_string()
}
fn files(ir: &crate::ir::AxumIr) -> BTreeMap<String, String> {
    crate::emit_files(ir)
}

#[test]
fn plain_app_emits_no_t7c_artifacts_or_dependencies() {
    let src = "application \"plain\", version: \"0.1.0\" do\n  set :rust, :none\n  get \"/health\" do\n    text \"ok\"\n  end\nend\n";
    let ir = compile_ok(src);
    assert!(!ir.has_t7c());
    let f = files(&ir);
    for p in ["src/http_client.rs", "src/realtime.rs", "src/web_push.rs", "src/webhooks.rs"] {
        assert!(!f.contains_key(p), "{p} must not be emitted for a plain app");
    }
    for dep in ["rustls", "webpki-roots", "tokio-stream", "futures-core", "futures-util", "ring", "base64"] {
        assert!(!f["Cargo.toml"].contains(dep), "plain app must not depend on {dep}");
    }
    for (rel, body) in &f {
        if rel.ends_with(".rs") {
            for needle in ["crate::realtime::", "crate::webhooks::", "crate::http_client::", "crate::web_push::"] {
                assert!(!body.contains(needle), "unexpected {needle} reference in {rel}");
            }
        }
    }
}

#[test]
fn refuses_duplicate_and_invalid_t7c_declarations() {
    let cases = [
        ("dup channel name", "application \"a\" do\n  channel :x, path: \"/a\"\n  channel :x, path: \"/b\"\nend\n"),
        ("dup channel path", "application \"a\" do\n  channel :x, path: \"/a\"\n  channel :y, path: \"/a\"\nend\n"),
        ("unknown channel", "application \"a\" do\n  get \"/x\" do\n    broadcast :missing, \"e\", \"d\"\n  end\nend\n"),
        ("webhook both", "application \"a\" do\n  webhook :x, path: \"/x\", url_env: \"X\", secret_env: \"S\"\nend\n"),
        ("webhook neither", "application \"a\" do\n  webhook :x, secret_env: \"S\"\nend\n"),
        ("tolerance zero", "application \"a\" do\n  webhook :x, path: \"/x\", secret_env: \"S\", tolerance_secs: 0\nend\n"),
        ("bad subject", "application \"a\" do\n  web_push subject: \"ftp://x\"\nend\n"),
    ];
    for (label, src) in cases {
        let err = compile_err(src);
        assert!(err.contains("E-T7C"), "{label}: expected E-T7C, got: {err}");
    }
}

#[test]
fn pack_channels_and_webhooks_inherit_mount_prefix_and_auth() {
    let src = "application \"packs\", version: \"0.1.0\" do\n  set :rust, :none\n  auth do\n    key_epoch current: 1, secret_env: \"AUTH_SECRET\"\n    token_ttl 900\n  end\n  pack :billing do\n    mount_prefix \"/billing\"\n    channel :invoice_events, path: \"/events/:invoice\"\n    webhook :invoice_hook, path: \"/hooks/invoice\", secret_env: \"HOOK_SECRET\"\n  end\n  mount :billing, at: \"/billing\", require_auth: true\n  get \"/health\" do\n    text \"ok\"\n  end\nend\n";
    let ir = compile_ok(src);
    let ch = &ir.t7c.channels[0];
    assert_eq!(ch.path, "/billing/events/:invoice");
    assert!(ch.auth_guard.is_protected());
    assert_eq!(ir.t7c.inbound_webhooks[0].path, "/billing/hooks/invoice");
}

#[test]
fn inbound_webhook_paths_exempted_from_csrf_and_fetch_metadata() {
    let src = "application \"hooks\", version: \"0.1.0\" do\n  set :rust, :none\n  use_layer :csrf\n  use_layer :fetch_metadata\n  webhook :stripe, path: \"/hooks/stripe\", secret_env: \"STRIPE_SECRET\"\n  get \"/health\" do\n    text \"ok\"\n  end\nend\n";
    let f = files(&compile_ok(src));
    let layers = &f["src/layers.rs"];
    let hits = layers.matches("/hooks/stripe").count();
    assert!(hits >= 2, "csrf + fetch_metadata skip lists must both include the webhook path (got {hits})");
}

fn run_cargo(prefix: &str, files: &BTreeMap<String, String>, test: bool) {
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let id = SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("r2r_axum_t7c_{prefix}_{}_{}", std::process::id(), id));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    for (rel, content) in files {
        let full = dir.join(rel);
        if let Some(p) = full.parent() { std::fs::create_dir_all(p).unwrap(); }
        std::fs::write(full, content).unwrap();
    }
    let target = std::env::var_os("CARGO_TARGET_DIR")
        .map(|d| PathBuf::from(d).join("axum_emitted_shared"))
        .unwrap_or_else(|| std::env::temp_dir().join("r2r_axum_emitted_shared"));
    let subcmd = if test { "test" } else { "check" };
    let manifest = dir.join("Cargo.toml");
    let run = |offline: bool| {
        let mut cmd = Command::new("cargo");
        cmd.arg(subcmd).arg("--locked");
        if offline {
            cmd.arg("--offline");
        }
        cmd.arg("--manifest-path")
            .arg(&manifest)
            .arg("--target-dir")
            .arg(&target)
            .env("RUSTFLAGS", "-Dwarnings")
            .output()
            .expect("cargo should execute")
    };
    let mut out = run(true);
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        if ["--offline", "no matching package named", "attempting to make an HTTP request", "failed to select a version", "cannot access the network"].iter().any(|p| stderr.contains(p)) {
            out = run(false);
        }
    }
    let _ = std::fs::remove_dir_all(&dir);
    assert!(out.status.success(), "T7C {prefix} crate failed RUSTFLAGS=-Dwarnings:\nSTDOUT:\n{}\nSTDERR:\n{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
}

const HTTP_CLIENT_SSRF_TEST: &str = r#"
#[cfg(test)]
mod t7c_ssrf_tests {
    use super::*;
    #[test]
    fn blocks_private_loopback_and_ipv4_mapped_ipv6() {
        for raw in [
            "127.0.0.1", "10.0.0.1", "172.16.0.1", "192.168.1.1", "169.254.169.254",
            "0.0.0.0", "0.1.2.3", "100.64.0.1", "::1", "::", "fc00::1", "fe80::1",
            "::ffff:127.0.0.1", "::ffff:169.254.169.254", "::ffff:10.0.0.1",
            "64:ff9b::127.0.0.1",
        ] {
            let ip: IpAddr = raw.parse().unwrap();
            assert!(is_blocked_ip(ip), "{raw} must be blocked");
        }
        assert!(!is_blocked_ip("93.184.216.34".parse().unwrap()));
        assert!(!is_blocked_ip("2606:2800:220:1:248:1893:25c8:1946".parse().unwrap()));
    }
    #[test]
    fn validates_scheme_whitespace_and_crlf() {
        assert!(validate_outbound_url("http://example.com/hook", false).is_err());
        assert!(validate_outbound_url("http://example.com/hook", true).is_err());
        assert!(validate_outbound_url("http://127.0.0.1:8080/hook", false).is_err());
        assert!(validate_outbound_url("http://127.0.0.1:8080/hook", true).is_ok());
        assert!(validate_outbound_url("https://example.com/a HTTP/1.1", false).is_err());
        assert!(validate_outbound_url("https://example.com/a\r\nX: 1", false).is_err());
    }
}
"#;

const WEBHOOK_CRYPTO_TEST: &str = r#"
#[cfg(test)]
mod t7c_crypto_tests {
    use super::*;
    #[test]
    fn hmac_verify_and_replay_rejection() {
        let ts = 1_700_000_000u64;
        let body = b"{\"ok\":true}";
        let sig = compute_signature_hex("s3cret", ts, body);
        assert!(verify_signature("s3cret", &ts.to_string(), &format!("sha256={sig}"), body, ts, 300).is_ok());
        assert!(verify_signature("s3cret", &ts.to_string(), &sig, body, ts + 10_000, 300).is_err());
        let guard = ReplayGuard::new();
        assert!(guard.check_and_record("k", ts, 300).is_ok());
        assert!(guard.check_and_record("k", ts, 300).is_err());
        std::env::set_var("T7C_UNIT_WH_SECRET", "s3cret");
        let mut h1 = HeaderMap::new();
        h1.insert("x-sokuryu-timestamp", ts.to_string().parse().unwrap());
        h1.insert("x-sokuryu-signature", format!("sha256={sig}").parse().unwrap());
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
        let live_sig = compute_signature_hex("s3cret", now, body);
        h1.insert("x-sokuryu-timestamp", now.to_string().parse().unwrap());
        h1.insert("x-sokuryu-signature", format!("sha256={live_sig}").parse().unwrap());
        assert!(verify_inbound_request("w", "T7C_UNIT_WH_SECRET", "x-sokuryu-signature", "x-sokuryu-timestamp", 300, &h1, body, &guard).is_ok());
        let mut h2 = HeaderMap::new();
        h2.insert("x-sokuryu-timestamp", now.to_string().parse().unwrap());
        h2.insert("x-sokuryu-signature", live_sig.to_ascii_uppercase().parse().unwrap());
        assert!(verify_inbound_request("w", "T7C_UNIT_WH_SECRET", "x-sokuryu-signature", "x-sokuryu-timestamp", 300, &h2, body, &guard).is_err());
    }
}
"#;

const WEB_PUSH_CRYPTO_TEST: &str = r#"
#[cfg(test)]
mod t7c_crypto_tests {
    use super::*;
    use ring::signature::KeyPair;
    #[test]
    fn vapid_jwt_is_well_formed() {
        let rng = ring::rand::SystemRandom::new();
        let pkcs8 = ring::signature::EcdsaKeyPair::generate_pkcs8(&ring::signature::ECDSA_P256_SHA256_FIXED_SIGNING, &rng).unwrap();
        let kp = ring::signature::EcdsaKeyPair::from_pkcs8(&ring::signature::ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8.as_ref(), &rng).unwrap();
        let enc = base64::engine::general_purpose::URL_SAFE_NO_PAD;
        let auth = build_vapid_authorization("https://push.example.com/x", "mailto:ops@example.com", &enc.encode(kp.public_key().as_ref()), &enc.encode(pkcs8.as_ref()), 1_700_000_000, 3600).unwrap();
        assert!(auth.starts_with("vapid t=") && auth.contains(", k="));
        let jwt = auth.strip_prefix("vapid t=").unwrap().split(", k=").next().unwrap();
        let parts: Vec<&str> = jwt.split('.').collect();
        assert_eq!(parts.len(), 3);
        assert!(String::from_utf8(enc.decode(parts[0]).unwrap()).unwrap().contains("ES256"));
    }
    #[test]
    fn aes128gcm_round_trips_and_headers_are_well_formed() {
        let rng = ring::rand::SystemRandom::new();
        let ua = ring::agreement::EphemeralPrivateKey::generate(&ring::agreement::ECDH_P256, &rng).unwrap();
        let ua_pub = ua.compute_public_key().unwrap();
        let aprev = ring::agreement::EphemeralPrivateKey::generate(&ring::agreement::ECDH_P256, &rng).unwrap();
        let as_pub = aprev.compute_public_key().unwrap();
        let shared = ring::agreement::agree_ephemeral(aprev, &ring::agreement::UnparsedPublicKey::new(&ring::agreement::ECDH_P256, ua_pub.as_ref()), |s| s.to_vec()).unwrap();
        let auth = [3u8; 16];
        let salt = [9u8; 16];
        let out = encrypt_with_ephemeral(ua_pub.as_ref(), &auth, as_pub.as_ref(), &shared, &salt, b"hello").unwrap();
        assert_eq!(out.len(), 86 + 5 + 1 + 16);
        assert_eq!(&out[16..20], &4096u32.to_be_bytes());
        assert_eq!(out[20], 65);
        assert_eq!(&out[21..86], as_pub.as_ref());
        let key_info: [&[u8]; 3] = [b"WebPush: info\x00", ua_pub.as_ref(), as_pub.as_ref()];
        let prk_key = ring::hkdf::Salt::new(ring::hkdf::HKDF_SHA256, &auth).extract(&shared);
        let mut ikm = [0u8; 32];
        prk_key.expand(&key_info, FixedLen(32)).unwrap().fill(&mut ikm).unwrap();
        let prk = ring::hkdf::Salt::new(ring::hkdf::HKDF_SHA256, &salt).extract(&ikm);
        let mut cek = [0u8; 16];
        prk.expand(&[b"Content-Encoding: aes128gcm\x00" as &[u8]], FixedLen(16)).unwrap().fill(&mut cek).unwrap();
        let mut nonce = [0u8; 12];
        prk.expand(&[b"Content-Encoding: nonce\x00" as &[u8]], FixedLen(12)).unwrap().fill(&mut nonce).unwrap();
        let key = ring::aead::LessSafeKey::new(ring::aead::UnboundKey::new(&ring::aead::AES_128_GCM, &cek).unwrap());
        let mut ct = out[86..].to_vec();
        let plain = key.open_in_place(ring::aead::Nonce::assume_unique_for_key(nonce), ring::aead::Aad::empty(), &mut ct).unwrap();
        assert_eq!(&plain[..plain.len() - 1], b"hello");
        assert_eq!(*plain.last().unwrap(), 0x02);
        let big = vec![b'x'; 4080];
        assert!(encrypt_with_ephemeral(ua_pub.as_ref(), &auth, as_pub.as_ref(), &shared, &salt, &big).is_err());
    }
}
"#;

#[test]
fn full_t7c_app_compiles_under_locked_offline_and_crypto_round_trips() {
    let src = "application \"t7c_full\", version: \"0.1.0\" do\n  set :rust, :none\n  use_layer :fetch_metadata\n  use_layer :csrf\n  auth do\n    key_epoch current: 1, secret_env: \"AUTH_SECRET\"\n    token_ttl 3600\n  end\n  channel :room_events, path: \"/events/:room\", buffer: 32, keep_alive_secs: 10\n  web_push subject: \"mailto:ops@example.com\"\n  webhook :stripe_in, path: \"/hooks/stripe\", secret_env: \"STRIPE_SECRET\" do\n    broadcast :room_events, \"stripe\", \"event\", raw_body\n    json({ received: true })\n  end\n  webhook :crm_out, url_env: \"CRM_URL\", secret_env: \"CRM_SECRET\"\n  telemetry :otel, service: \"t7c-full\"\n  get \"/health\" do\n    text \"ok\"\n  end\n  get \"/events-auth/:room\", require_auth: true do\n    broadcast :room_events, params[:room], \"auth\", \"hello\"\n    json({ ok: true })\n  end\n  post \"/hash\" do\n    h = password_hash(\"pw\")\n    text h\n  end\n  post \"/rooms/:room/messages\" do\n    trace = headers[\"x-trace\"]\n    broadcast :room_events, params[:room], \"message\", raw_body\n    json({ ok: true, trace: trace })\n  end\n  post \"/notify\" do\n    deliver_webhook :crm_out, \"user.created\", \"{\\\"id\\\":1}\"\n    send_web_push(\"https://push.example.com/x\", \"p256dh\", \"auth\", \"hello\")\n    text \"sent\"\n  end\n  post \"/dynamic\" do\n    deliver_webhook(\"https://example.com/hook\", \"s3cret\", \"evt\", \"{}\")\n    text \"ok\"\n  end\nend\n";
    let ir = compile_ok(src);
    assert!(ir.has_channels() && ir.has_web_push() && ir.has_inbound_webhooks() && ir.has_outbound_webhooks());
    let mut f = files(&ir);
    assert!(f.contains_key("Cargo.lock"), "full app must pin Cargo.lock; deps:\n{}", f["Cargo.toml"]);
    for p in ["src/http_client.rs", "src/realtime.rs", "src/web_push.rs", "src/webhooks.rs", "src/layers.rs", "src/main.rs"] {
        assert!(f.contains_key(p), "missing emitted file {p}");
    }
    let toml = &f["Cargo.toml"];
    assert!(!toml.contains("tokio-stream"), "unused tokio-stream must not be emitted");
    for dep in ["futures-core", "futures-util", "rustls", "webpki-roots", "ring", "base64"] {
        assert!(toml.contains(dep), "missing dependency {dep}");
    }
    let main = &f["src/main.rs"];
    for m in ["mod http_client;", "mod realtime;", "mod web_push;", "mod webhooks;"] {
        assert!(main.contains(m), "main.rs missing {m}");
    }
    assert!(f["src/routes.rs"].contains("T7C_CHANNELS") && f["src/routes.rs"].contains("T7C_WEBHOOK_REPLAY"));
    for (rel, body) in &f {
        if rel.ends_with(".rs") {
            assert!(!body.contains("unsafe "), "unexpected unsafe in {rel}");
        }
    }
    f.get_mut("src/http_client.rs").unwrap().push_str(HTTP_CLIENT_SSRF_TEST);
    f.get_mut("src/webhooks.rs").unwrap().push_str(WEBHOOK_CRYPTO_TEST);
    f.get_mut("src/web_push.rs").unwrap().push_str(WEB_PUSH_CRYPTO_TEST);
    run_cargo("full", &f, true);
}

#[test]
fn inbound_only_webhook_app_skips_http_client_and_compiles() {
    let src = "application \"t7c_inbound\", version: \"0.1.0\" do\n  set :rust, :none\n  use_layer :csrf\n  use_layer :fetch_metadata\n  webhook :hook_in, path: \"/hooks/in\", secret_env: \"HOOK_SECRET\" do\n    json({ received: true })\n  end\n  get \"/health\" do\n    text \"ok\"\n  end\nend\n";
    let ir = compile_ok(src);
    assert!(ir.has_inbound_webhooks());
    assert!(!ir.needs_http_client());
    let f = files(&ir);
    assert!(f.contains_key("src/webhooks.rs"));
    assert!(!f.contains_key("src/http_client.rs"), "inbound-only app must not emit src/http_client.rs");
    assert!(!f.contains_key("src/realtime.rs"));
    assert!(!f.contains_key("src/web_push.rs"));
    assert!(!f["Cargo.toml"].contains("rustls"), "inbound-only app must not depend on rustls");
    for (rel, body) in &f {
        if rel.ends_with(".rs") {
            assert!(!body.contains("crate::http_client::"), "unexpected http_client ref in {rel}");
        }
    }
    run_cargo("inbound", &f, false);
}
