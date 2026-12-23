use r2r_rmcp::{compile, emit_files, emit_part_files};
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::process::Command;

fn smoke_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("r2r_rmcp_auth_{tag}_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("create temp smoke dir");
    dir
}

fn smoke_target_dir() -> PathBuf {
    let dir = std::env::temp_dir().join("r2r_rmcp_emit_smoke_target");
    std::fs::create_dir_all(&dir).expect("create smoke target dir");
    dir
}

fn write_emitted(dir: &PathBuf, files: &BTreeMap<String, String>) {
    for (rel, content) in files {
        let full = dir.join(rel);
        if let Some(p) = full.parent() {
            std::fs::create_dir_all(p).expect("create parent dirs");
        }
        std::fs::write(full, content).expect("write emitted file");
    }
}

fn run_cargo_locked(
    prefix_args: &[&str],
    manifest: &std::path::Path,
    target_dir: Option<&std::path::Path>,
    deny_warnings: bool,
) -> std::process::Output {
    let run = |offline: bool| {
        let mut cmd = Command::new("cargo");
        cmd.args(prefix_args).arg("--locked");
        if offline {
            cmd.arg("--offline");
        }
        cmd.arg("--manifest-path").arg(manifest);
        if let Some(td) = target_dir {
            cmd.env("CARGO_TARGET_DIR", td);
        }
        if deny_warnings {
            cmd.env("RUSTFLAGS", "-Dwarnings");
        }
        cmd.output().expect("cargo command should run")
    };
    let out = run(true);
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr);
        if err.contains("--offline")
            || err.contains("no matching package named")
            || err.contains("attempting to make an HTTP request")
        {
            return run(false);
        }
    }
    out
}

#[test]
fn parses_unified_auth_dsl_and_precomputes_masks() {
    let src = r#"
mcp "auth_demo" do
  transport :http, port: 8080, path: "/mcp"

  auth do
    kernel :auth_core, over: :direct
    principal :user, id: :i64, claims: [:email, :org_id]
    scope :read_posts, bit: 0
    scope :write_posts, bit: 1
    scope :admin_ops
    role :viewer, scopes: [:read_posts]
    role :editor, scopes: [:read_posts, :write_posts]
    key_epoch current: 2, accept_previous: true, secret_env: "SOKURYU_AUTH_SECRET"
    token_ttl 900
    rate_limit burst: 60, refill_per_sec: 10
    oauth2 resource: "https://api.example.com", issuer: "https://auth.example.com", pkce: :s256
    passkey rp_id: "example.com", rp_name: "Example"
    stdio_auth env: "SOKURYU_MCP_TOKEN", default_scopes: [:read_posts], allow_unauthenticated: false
    audit :jsonl
  end

  tool :list_posts, description: "List posts", require_scope: :read_posts do
    "ok"
  end

  tool :publish_post, description: "Publish", require_scope: [:read_posts, :write_posts], require_role: :editor, pack: :cms do
    "published"
  end
end
"#;
    let ir = compile("auth_demo.rbst", src).expect("valid auth DSL compiles");
    let auth = ir.auth.as_ref().expect("auth spec present");
    assert_eq!(auth.kernel.as_ref().map(|k| (k.name.as_str(), k.over.as_str())), Some(("auth_core", "direct")));
    assert_eq!(auth.scopes.len(), 3);
    assert_eq!(auth.scope_bit("read_posts"), Some(0));
    assert_eq!(auth.scope_bit("write_posts"), Some(1));
    assert_eq!(auth.scope_bit("admin_ops"), Some(2));
    assert_eq!(auth.role_scope_mask("viewer"), Some(1));
    assert_eq!(auth.role_scope_mask("editor"), Some(3));
    assert_eq!(auth.key_epoch.current, 2);
    assert!(auth.key_epoch.accept_previous);
    assert_eq!(auth.token_ttl, 900);
    assert!(auth.audit_jsonl);
    assert_eq!(auth.stdio_auth.default_scope_mask, 1);
    assert!(!auth.stdio_auth.allow_unauthenticated);
    assert_eq!(
        auth.resource_metadata_url().as_deref(),
        Some("https://api.example.com/.well-known/oauth-protected-resource")
    );
    assert_eq!(ir.tools[0].auth_guard.required_scope_mask, 1);
    assert_eq!(ir.tools[1].auth_guard.required_scope_mask, 3);
    assert_eq!(ir.tools[1].auth_guard.require_roles, vec!["editor"]);
    assert_eq!(ir.tools[1].auth_guard.pack.as_deref(), Some("cms"));

    // Part emission wires kernel direct delegation helper cleanly.
    let parts = emit_part_files(&ir);
    let part_auth = parts.get("auth.rs").expect("part auth.rs emitted");
    assert!(part_auth.contains("crate::auth_core_direct::InProcessAuthCoreCap"));
}

#[test]
fn rejects_invalid_auth_declarations_with_exact_error_codes() {
    let cases: &[(&str, &str)] = &[
        (
            "E-AUTH-SCOPE-BIT",
            r#"mcp "bad" do auth do scope :too_high, bit: 64 end end"#,
        ),
        (
            "E-AUTH-SCOPE-BIT",
            r#"mcp "bad" do auth do scope :a, bit: 1; scope :b, bit: 1 end end"#,
        ),
        (
            "E-AUTH-DUP-SCOPE",
            r#"mcp "bad" do auth do scope :a, bit: 0; scope :a, bit: 1 end end"#,
        ),
        (
            "E-AUTH-DUP-ROLE",
            r#"mcp "bad" do auth do scope :a, bit: 0; role :r, scopes: [:a]; role :r, scopes: [:a] end end"#,
        ),
        (
            "E-AUTH-UNKNOWN-SCOPE",
            r#"mcp "bad" do auth do scope :a, bit: 0; role :r, scopes: [:missing] end end"#,
        ),
        (
            "E-AUTH-UNKNOWN-SCOPE",
            r#"mcp "bad" do auth do scope :a, bit: 0 end; tool :t, description: "x", require_scope: :nope do "ok" end end"#,
        ),
        (
            "E-AUTH-UNKNOWN-ROLE",
            r#"mcp "bad" do auth do scope :a, bit: 0; role :viewer, scopes: [:a] end; tool :t, description: "x", require_role: :boss do "ok" end end"#,
        ),
        (
            "E-AUTH-REQUIRED",
            r#"mcp "bad" do tool :t, description: "x", require_auth: true do "ok" end end"#,
        ),
        (
            "E-AUTH-KEY-EPOCH",
            r#"mcp "bad" do auth do key_epoch current: 0 end end"#,
        ),
    ];
    for (expected_code, src) in cases {
        let err = compile("bad.rbst", src).expect_err("invalid spec must fail");
        let msg = err.to_string();
        assert!(
            msg.contains(expected_code),
            "expected error code {expected_code}, got: {msg}"
        );
    }
}

#[test]
fn supports_shared_use_dsl_auth_fragment_with_passkey() {
    let dir = smoke_dir("fragment");
    let auth_frag = r#"
fragment dsl: :auth do
  auth do
    scope :read_items, bit: 0
    role :reader, scopes: [:read_items]
    key_epoch current: 1, accept_previous: true, secret_env: "SOKURYU_AUTH_SECRET"
    passkey rp_id: "example.com", origin: "https://example.com"
    audit :jsonl
  end
end
"#;
    let main_spec = r#"
mcp "shared_auth_srv" do
  use_dsl "auth.rbst"
  tool :get_item, description: "Read", require_scope: :read_items, require_role: :reader do
    "item"
  end
end
"#;
    std::fs::write(dir.join("auth.rbst"), auth_frag).expect("write fragment");
    let main_path = dir.join("server.rbst");
    std::fs::write(&main_path, main_spec).expect("write main spec");
    let ir = compile(main_path.to_str().unwrap(), main_spec).expect("shared auth fragment compiles");
    assert!(ir.auth.is_some());
    assert_eq!(ir.tools[0].auth_guard.required_scope_mask, 1);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn legacy_http_auth_setting_without_auth_block_stays_unchanged() {
    let src = r#"
mcp "legacy_http" do
  secret :api_token, env: "API_TOKEN"
  transport :http, port: 8080, path: "/mcp", auth_setting: :api_token
  tool :ping, description: "Ping" do
    "pong"
  end
end
"#;
    let ir = compile("legacy.rbst", src).expect("legacy spec compiles");
    assert!(ir.auth.is_none());
    let files = emit_files(&ir);
    assert!(!files.contains_key("src/auth.rs"), "no auth.rs without auth block");
    let cargo = files.get("Cargo.toml").unwrap();
    assert!(!cargo.contains("ring ="), "no ring dep without auth block");
    assert!(!cargo.contains("base64 ="), "no base64 dep without auth block");
    assert!(cargo.contains(r#"subtle = "2""#), "bearer auth must pin subtle");
    let main_rs = files.get("src/main.rs").unwrap();
    assert!(main_rs.contains("require_bearer"));
    assert!(main_rs.contains("subtle::ConstantTimeEq"), "bearer compare must use subtle::ConstantTimeEq");
    let lock = files.get("Cargo.lock").unwrap();
    assert!(!lock.contains("name = \"ring\""));
    assert!(lock.contains("name = \"subtle\""));
}

#[test]
fn emitted_http_mcp_auth_compiles_and_enforces_tokens_rbac_pack_ratelimit_and_oauth_metadata() {
    let src = r#"
mcp "secure_http_mcp" do
  transport :http, port: 8080, path: "/mcp"
  auth do
    principal :user, id: :string, claims: [:email]
    scope :read_posts, bit: 0
    scope :write_posts, bit: 1
    role :viewer, scopes: [:read_posts]
    role :editor, scopes: [:read_posts, :write_posts]
    key_epoch current: 2, accept_previous: true, secret_env: "SOKURYU_TEST_HTTP_SECRET"
    token_ttl 900
    rate_limit burst: 2, refill_per_sec: 1
    oauth2 resource: "https://api.example.com", issuer: "https://auth.example.com", pkce: :s256
    audit :jsonl
  end

  tool :read_post, description: "Read post", require_scope: :read_posts do
    "post-body"
  end

  tool :publish_post, description: "Publish post", require_scope: :write_posts, require_role: :editor, pack: :cms do
    "published"
  end
end
"#;
    let ir = compile("secure_http.rbst", src).expect("http auth spec compiles");
    let mut files = emit_files(&ir);
    assert!(files.contains_key("src/auth.rs"));
    assert!(files.contains_key("Cargo.lock"), "vetted lockfile must pin ring + base64");
    let cargo = files.get("Cargo.toml").unwrap();
    assert!(cargo.contains(r#"ring = "0.17""#));
    assert!(cargo.contains(r#"base64 = "0.22""#));
    assert!(cargo.contains(r#"zeroize = "1""#));
    let auth_rs = files.get("src/auth.rs").unwrap();
    assert!(auth_rs.contains("zeroize::Zeroizing"), "auth secrets must use zeroize::Zeroizing");

    // Append live runtime tests into emitted src/main.rs to verify crypto, rotation, revocation,
    // RBAC, pack boundaries, JSONL audit, 401 WWW-Authenticate, 429 rate limit, and RFC 9728!
    let live_tests = r#"
#[cfg(test)]
mod live_auth_tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    async fn raw_http_request(addr: std::net::SocketAddr, req: &str) -> String {
        let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        stream.write_all(req.as_bytes()).await.unwrap();
        stream.shutdown().await.unwrap();
        let mut buf = String::new();
        stream.read_to_string(&mut buf).await.unwrap();
        buf
    }

    #[tokio::test]
    async fn end_to_end_http_auth_crypto_rbac_pack_audit_and_middleware() {
        let secret = "0123456789abcdef0123456789abcdef_secret_material";
        std::env::remove_var(auth::SECRET_ENV);
        assert!(auth::init_auth().is_err(), "missing secret must fail closed");
        std::env::set_var(auth::SECRET_ENV, "too-short");
        assert!(auth::init_auth().is_err(), "short secret must fail closed");
        std::env::set_var(auth::SECRET_ENV, secret);
        auth::init_auth().expect("32+ byte secret passes");
        auth::clear_revoked_jtis();
        auth::reset_rate_limits();

        let future_exp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs()
            + 600;

        // Current epoch (2) and previous epoch (1) both verify; epoch 3 rejected.
        let editor_claims = auth::SokuryuTokenClaims {
            sub: "user-42".to_string(),
            role: "editor".to_string(),
            scopes: auth::SCOPE_READ_POSTS | auth::SCOPE_WRITE_POSTS,
            epoch: 2,
            exp: future_exp,
            jti: "jti-editor-1".to_string(),
            pack: Some("cms".to_string()),
        };
        let tok_e2 = auth::mint_sokuryu_token(&editor_claims).expect("mint epoch 2");
        assert!(tok_e2.starts_with("sokuryu1."));
        assert_eq!(auth::verify_sokuryu_token(&tok_e2).unwrap(), editor_claims);

        let prev_claims = auth::SokuryuTokenClaims { epoch: 1, jti: "jti-prev-1".to_string(), ..editor_claims.clone() };
        let tok_e1 = auth::mint_sokuryu_token(&prev_claims).expect("mint epoch 1");
        assert_eq!(auth::verify_sokuryu_token(&tok_e1).unwrap().epoch, 1);

        let bad_epoch = auth::SokuryuTokenClaims { epoch: 3, jti: "jti-e3".to_string(), ..editor_claims.clone() };
        let tok_e3 = auth::mint_sokuryu_token(&bad_epoch).expect("mint epoch 3");
        assert_eq!(auth::verify_sokuryu_token(&tok_e3), Err(auth::AuthError::UnsupportedEpoch));

        // Tampered signature rejected.
        let tampered = format!("{tok_e2}x");
        assert!(matches!(auth::verify_sokuryu_token(&tampered), Err(auth::AuthError::MalformedToken | auth::AuthError::InvalidSignature)));

        // Expired token rejected.
        let exp_claims = auth::SokuryuTokenClaims { exp: 1, jti: "jti-exp".to_string(), ..editor_claims.clone() };
        let tok_exp = auth::mint_sokuryu_token(&exp_claims).expect("mint expired");
        assert_eq!(auth::verify_sokuryu_token(&tok_exp), Err(auth::AuthError::Expired));

        // Revocation enforced.
        auth::revoke_jti("jti-prev-1");
        assert!(auth::is_revoked("jti-prev-1"));
        assert_eq!(auth::verify_sokuryu_token(&tok_e1), Err(auth::AuthError::Revoked));

        // Per-tool RBAC, scope, and pack boundary checks inside CURRENT_PRINCIPAL.
        assert_eq!(
            auth::authorize_tool("read_post", auth::SCOPE_READ_POSTS, "read_posts", &[], None),
            Err(auth::AuthError::Unauthenticated)
        );
        auth::CURRENT_PRINCIPAL.scope(editor_claims.clone(), async {
            assert!(auth::authorize_tool("publish_post", auth::SCOPE_WRITE_POSTS, "write_posts", &["editor"], Some("cms")).is_ok());
            let wrong_pack = auth::authorize_tool("publish_post", auth::SCOPE_WRITE_POSTS, "write_posts", &["editor"], Some("billing")).unwrap_err();
            assert!(wrong_pack.to_string().contains("pack_denied"));
        }).await;

        let viewer_claims = auth::SokuryuTokenClaims {
            sub: "user-7".to_string(),
            role: "viewer".to_string(),
            scopes: auth::SCOPE_READ_POSTS,
            epoch: 2,
            exp: future_exp,
            jti: "jti-viewer-1".to_string(),
            pack: Some("cms".to_string()),
        };
        auth::CURRENT_PRINCIPAL.scope(viewer_claims.clone(), async {
            let err = auth::authorize_tool("publish_post", auth::SCOPE_WRITE_POSTS, "write_posts", &["editor"], Some("cms")).unwrap_err();
            assert!(err.to_string().contains("insufficient_scope"));
            assert!(err.to_string().contains("write_posts"));
        }).await;

        // Audit JSONL contains required fields and never leaks secret or token.
        let audit = auth::format_audit_record(Some(&editor_claims), "write_posts", Some("cms"), "tool:publish_post", "allow", "ok");
        let v: serde_json::Value = serde_json::from_str(&audit).expect("valid JSONL");
        assert_eq!(v["surface"], "mcp");
        assert_eq!(v["action"], "tool:publish_post");
        assert_eq!(v["decision"], "allow");
        assert_eq!(v["pack"], "cms");
        assert_eq!(v["key_epoch"], 2);
        assert!(!audit.contains(secret));
        assert!(!audit.contains(&tok_e2));

        // Spin up live Axum router with middleware + RFC 9728 metadata endpoint.
        let app = axum::Router::new()
            .route("/mcp", axum::routing::get(|| async { "mcp-ok" }))
            .layer(axum::middleware::from_fn(auth::require_auth_middleware))
            .route("/.well-known/oauth-protected-resource", axum::routing::get(auth::oauth_protected_resource_metadata));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move { let _ = axum::serve(listener, app).await; });

        // 1) RFC 9728 discovery endpoint is unauthenticated & returns JSON metadata.
        let meta_resp = raw_http_request(addr, "GET /.well-known/oauth-protected-resource HTTP/1.1
Host: localhost
Connection: close

").await;
        assert!(meta_resp.starts_with("HTTP/1.1 200"), "meta_resp={meta_resp}");
        assert!(meta_resp.contains("https://api.example.com"), "meta_resp={meta_resp}");
        assert!(meta_resp.contains("https://auth.example.com"), "meta_resp={meta_resp}");

        // 2) Missing bearer -> 401 + RFC 9728 WWW-Authenticate header.
        let unauth_resp = raw_http_request(addr, "GET /mcp HTTP/1.1
Host: localhost
Connection: close

").await;
        assert!(unauth_resp.starts_with("HTTP/1.1 401"), "unauth_resp={unauth_resp}");
        assert!(unauth_resp.to_ascii_lowercase().contains("www-authenticate: bearer resource_metadata=\"https://api.example.com/.well-known/oauth-protected-resource\""), "unauth_resp={unauth_resp}");

        // 3) Valid bearer succeeds up to burst=2, then 3rd request hits 429 Too Many Requests.
        let ok_req = format!("GET /mcp HTTP/1.1
Host: localhost
Authorization: Bearer {tok_e2}
Connection: close

");
        let r1 = raw_http_request(addr, &ok_req).await;
        let r2 = raw_http_request(addr, &ok_req).await;
        let r3 = raw_http_request(addr, &ok_req).await;
        assert!(r1.starts_with("HTTP/1.1 200"), "r1={r1}");
        assert!(r2.starts_with("HTTP/1.1 200"), "r2={r2}");
        assert!(r3.starts_with("HTTP/1.1 429"), "r3={r3}");

        server.abort();
    }
}
"#;
    files.get_mut("src/main.rs").unwrap().push_str(live_tests);

    let dir = smoke_dir("http_live");
    write_emitted(&dir, &files);
    let td = smoke_target_dir();
    let out = run_cargo_locked(&["test"], &dir.join("Cargo.toml"), Some(&td), true);
    assert!(
        out.status.success(),
        "emitted HTTP auth crate tests failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn emitted_stdio_mcp_auth_enforces_fail_closed_and_least_privilege_scopes() {
    let strict_src = r#"
mcp "stdio_strict_mcp" do
  transport :stdio
  auth do
    scope :read_docs, bit: 0
    scope :delete_docs, bit: 1
    role :reader, scopes: [:read_docs]
    key_epoch current: 1, accept_previous: false, secret_env: "SOKURYU_TEST_STDIO_SECRET"
    stdio_auth env: "SOKURYU_TEST_STDIO_TOKEN", default_scopes: [:read_docs], allow_unauthenticated: false
    audit :jsonl
  end

  tool :read_doc, description: "Read", require_scope: :read_docs do
    "doc"
  end

  tool :delete_doc, description: "Delete", require_scope: :delete_docs do
    "deleted"
  end
end
"#;
    let ir = compile("stdio_strict.rbst", strict_src).expect("stdio strict spec compiles");
    let mut files = emit_files(&ir);
    assert!(files.contains_key("src/auth.rs"));
    assert!(files.contains_key("Cargo.lock"));

    let stdio_tests = r#"
#[cfg(test)]
mod live_stdio_tests {
    use super::*;

    #[test]
    fn stdio_fail_closed_and_scope_enforcement() {
        let secret = "stdio_secret_material_at_least_32_bytes_long!!";
        std::env::set_var(auth::SECRET_ENV, secret);
        std::env::remove_var(auth::STDIO_AUTH_ENV);
        auth::set_stdio_principal(None);
        auth::clear_revoked_jtis();

        // Fail-closed when token absent and allow_unauthenticated == false.
        assert!(auth::init_stdio_principal().is_err());

        // Fail-closed on invalid token.
        std::env::set_var(auth::STDIO_AUTH_ENV, "sokuryu1.bad.sig");
        assert!(auth::init_stdio_principal().is_err());

        // Valid least-privilege token binds principal and enforces per-tool scopes.
        let exp = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() + 600;
        let claims = auth::SokuryuTokenClaims {
            sub: "cli-op".to_string(),
            role: "reader".to_string(),
            scopes: auth::SCOPE_READ_DOCS,
            epoch: 1,
            exp,
            jti: "jti-stdio-1".to_string(),
            pack: None,
        };
        let tok = auth::mint_sokuryu_token(&claims).unwrap();
        std::env::set_var(auth::STDIO_AUTH_ENV, &tok);
        let bound = auth::init_stdio_principal().expect("valid stdio token binds");
        assert_eq!(bound.sub, "cli-op");
        assert!(auth::authorize_tool("read_doc", auth::SCOPE_READ_DOCS, "read_docs", &[], None).is_ok());
        let deny = auth::authorize_tool("delete_doc", auth::SCOPE_DELETE_DOCS, "delete_docs", &[], None).unwrap_err();
        assert!(deny.to_string().contains("insufficient_scope"));
    }
}
"#;
    files.get_mut("src/main.rs").unwrap().push_str(stdio_tests);
    let dir = smoke_dir("stdio_strict");
    write_emitted(&dir, &files);
    let td = smoke_target_dir();
    let out = run_cargo_locked(&["test"], &dir.join("Cargo.toml"), Some(&td), true);
    assert!(
        out.status.success(),
        "emitted stdio strict auth crate tests failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let _ = std::fs::remove_dir_all(&dir);

    // Also verify allow_unauthenticated: true binds ONLY default_scopes (least-privilege).
    let local_src = strict_src.replace("allow_unauthenticated: false", "allow_unauthenticated: true");
    let local_ir = compile("stdio_local.rbst", &local_src).expect("stdio local spec compiles");
    let mut local_files = emit_files(&local_ir);
    let local_test = r#"
#[cfg(test)]
mod live_stdio_local_tests {
    use super::*;
    #[test]
    fn stdio_unauthenticated_binds_least_privilege_default_scopes() {
        std::env::set_var(auth::SECRET_ENV, "stdio_secret_material_at_least_32_bytes_long!!");
        std::env::remove_var(auth::STDIO_AUTH_ENV);
        auth::set_stdio_principal(None);
        let bound = auth::init_stdio_principal().expect("allow_unauthenticated binds local principal");
        assert_eq!(bound.scopes, auth::SCOPE_READ_DOCS);
        assert!(auth::authorize_tool("read_doc", auth::SCOPE_READ_DOCS, "read_docs", &[], None).is_ok());
        assert!(auth::authorize_tool("delete_doc", auth::SCOPE_DELETE_DOCS, "delete_docs", &[], None).is_err());
    }
}
"#;
    local_files.get_mut("src/main.rs").unwrap().push_str(local_test);
    let dir2 = smoke_dir("stdio_local");
    write_emitted(&dir2, &local_files);
    let out2 = run_cargo_locked(&["test"], &dir2.join("Cargo.toml"), Some(&td), true);
    assert!(
        out2.status.success(),
        "emitted stdio local auth crate tests failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&out2.stdout),
        String::from_utf8_lossy(&out2.stderr)
    );
    let _ = std::fs::remove_dir_all(&dir2);
}

#[test]
fn token_ttl_accepts_duration_literals_and_emits_u64_secs() {
    for (expr, expected_secs) in [("1.hour", 3600u64), ("30.minutes", 1800u64), ("1.day", 86_400u64)] {
        let src = format!(
            r#"mcp "ttl_dur" do
  transport :http, port: 8080, path: "/mcp"
  auth do
    scope :read, bit: 0
    key_epoch current: 1, accept_previous: false, secret_env: "SOKURYU_AUTH_SECRET"
    token_ttl {expr}
  end
  tool :ping, description: "Ping", require_scope: :read do
    "pong"
  end
end"#
        );
        let ir = compile("ttl_dur.rbst", &src).expect("duration literal token_ttl compiles");
        assert_eq!(ir.auth.as_ref().unwrap().token_ttl, expected_secs);
        let parts = emit_part_files(&ir);
        let auth_rs = parts.get("auth.rs").expect("auth.rs emitted");
        assert!(
            auth_rs.contains(&format!("pub const TOKEN_TTL_SECS: u64 = {expected_secs};")),
            "missing TOKEN_TTL_SECS for {expr}: {auth_rs}"
        );
    }
}

#[test]
fn token_ttl_rejects_non_positive_subsecond_and_invalid_literals() {
    for bad in ["0", "-5", "0.seconds", "-5.seconds", "500.milliseconds", "\"1h\""] {
        let src = format!(r#"mcp "bad_ttl" do auth do token_ttl {bad} end end"#);
        let err = compile("bad_ttl.rbst", &src).expect_err("invalid token_ttl must fail");
        let msg = err.to_string();
        assert!(msg.contains("E-AUTH-SYNTAX"), "expected E-AUTH-SYNTAX for `{bad}`, got: {msg}");
    }
}
