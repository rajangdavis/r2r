use r2r_axum::{compile, HttpMethod};
use r2r_core::types::ScalarType;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

fn make_temp_dir(prefix: &str) -> PathBuf {
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let id = SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("r2r_axum_auth_{prefix}_{}_{}", std::process::id(), id));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn assert_err_code(src: &str, expected_code: &str) {
    let err = compile("test_auth.rbst", src).expect_err(&format!("expected error {expected_code}"));
    let rendered = err.to_string();
    assert!(
        rendered.contains(expected_code),
        "expected diagnostic `{expected_code}`, got:\n{rendered}"
    );
}

#[test]
fn parses_full_auth_credentials_env_secret_and_route_guards() {
    let src = r#"
application "secure_app", version: "1.0.0" do
  auth do
    kernel :auth_core, over: :direct
    principal :user, id: :i64, claims: [:email, :org_id]
    scope :read
    scope :write, bit: 1
    scope :admin, bit: 63
    role :editor, scopes: [:read, :write]
    role :superadmin, scopes: [:read, :write, :admin]
    key_epoch current: 2, accept_previous: false, secret_env: "APP_AUTH_SECRET"
    token_ttl 1800
    rate_limit burst: 30, refill_per_sec: 10
    oauth2 resource: "https://api.example.com", issuer: "https://auth.example.com", pkce: :s256, authorize_path: "/auth/authorize", token_path: "/auth/token"
    passkey rp_id: "example.com", origin: "https://example.com"
    stdio_auth mode: :bearer, env: "MCP_TOKEN"
    audit :jsonl
  end

  credentials path: "config/creds.yml.enc", key_env: "APP_MASTER_KEY", key_file: "config/app.key"
  env :log_level, env: "LOG_LEVEL", required: false, default: "info", type: :string
  env :max_conn, env: "MAX_CONN", required: true, type: :int
  env :debug_mode, required: false, default: false, type: :bool
  secret :jwt_signing_key, env: "JWT_SIGNING_KEY"

  get "/public" do
    render plain: "ok"
  end

  get "/items", require_auth: true, require_scope: :read, pack: :catalog do
    render plain: "items"
  end

  post "/items", require_scope: [:read, :write], require_role: :editor do
    render plain: "created"
  end
end
"#;
    let ir = compile("secure_app.rbst", src).unwrap();
    assert!(ir.has_auth());
    assert!(ir.has_credentials());

    let auth = ir.auth.as_ref().unwrap();
    assert_eq!(auth.kernel_part.as_deref(), Some("auth_core"));
    let principal = auth.principal.as_ref().unwrap();
    assert_eq!(principal.name, "user");
    assert_eq!(principal.id_type, "i64");
    assert_eq!(principal.claims, vec!["email", "org_id"]);

    assert_eq!(auth.scope_bit("read"), Some(0));
    assert_eq!(auth.scope_bit("write"), Some(1));
    assert_eq!(auth.scope_bit("admin"), Some(63));
    assert_eq!(auth.scope_mask(&["read".into(), "admin".into()]), Some((1u64 << 0) | (1u64 << 63)));
    assert_eq!(auth.scope_mask(&["missing".into()]), None);

    let editor = auth.find_role("editor").unwrap();
    assert_eq!(editor.scope_mask, (1u64 << 0) | (1u64 << 1));
    let superadmin = auth.find_role("superadmin").unwrap();
    assert_eq!(superadmin.scope_mask, (1u64 << 0) | (1u64 << 1) | (1u64 << 63));

    assert_eq!(auth.key_epoch.current, 2);
    assert!(!auth.key_epoch.accept_previous);
    assert_eq!(auth.key_epoch.secret_env, "APP_AUTH_SECRET");
    assert_eq!(auth.token_ttl_secs, 1800);
    let rl = auth.rate_limit.as_ref().unwrap();
    assert_eq!((rl.burst, rl.refill_per_sec), (30, 10));

    let oauth = auth.oauth2.as_ref().unwrap();
    assert_eq!(oauth.resource, "https://api.example.com");
    assert_eq!(oauth.issuer, "https://auth.example.com");
    assert!(oauth.pkce_s256);
    assert_eq!(oauth.authorize_path, "/auth/authorize");
    assert_eq!(oauth.token_path, "/auth/token");

    let pk = auth.passkey.as_ref().unwrap();
    assert_eq!(pk.rp_id, "example.com");
    assert_eq!(pk.origin, "https://example.com");
    assert!(auth.audit_jsonl);

    let creds = ir.credentials.as_ref().unwrap();
    assert_eq!(creds.path, "config/creds.yml.enc");
    assert_eq!(creds.key_env, "APP_MASTER_KEY");
    assert_eq!(creds.key_file.as_deref(), Some("config/app.key"));

    assert_eq!(ir.settings.len(), 4);
    assert_eq!(ir.settings[0].env, "LOG_LEVEL");
    assert!(!ir.settings[0].secret);
    assert!(ir.settings[0].optional);
    assert_eq!(ir.settings[0].default.as_deref(), Some("info"));
    assert_eq!(ir.settings[1].ty, ScalarType::I64);
    assert!(!ir.settings[1].optional);
    assert_eq!(ir.settings[2].env, "DEBUG_MODE");
    assert_eq!(ir.settings[2].ty, ScalarType::Bool);
    assert_eq!(ir.settings[3].name, "jwt_signing_key");
    assert!(ir.settings[3].secret);
    assert!(!ir.settings[3].optional);
    assert!(ir.settings[3].default.is_none());

    assert!(!ir.routes[0].auth_guard.is_protected());
    assert!(ir.routes[1].auth_guard.is_protected());
    assert!(ir.routes[1].auth_guard.require_auth);
    assert_eq!(ir.routes[1].auth_guard.required_scopes, vec!["read"]);
    assert_eq!(ir.routes[1].auth_guard.pack.as_deref(), Some("catalog"));
    assert!(ir.routes[2].auth_guard.is_protected());
    assert_eq!(ir.routes[2].auth_guard.required_scopes, vec!["read", "write"]);
    assert_eq!(ir.routes[2].auth_guard.required_roles, vec!["editor"]);
}

#[test]
fn parses_controller_guards_and_merges_into_lowered_routes() {
    let src = r#"
application "ctrl_auth" do
  auth do
    scope :posts_read, bit: 0
    scope :posts_write, bit: 1
    role :author, scopes: [:posts_read, :posts_write]
  end

  controller :posts do
    require_auth
    require_scope :posts_read
    require_scope :posts_write, only: [:create, :destroy]
    require_role :author, except: [:index]
    pack :blog

    def index
      render plain: "index"
    end
    def create
      render plain: "create"
    end
    def destroy
      render plain: "destroy"
    end
  end

  resources :posts, only: [:index, :create, :destroy]
end
"#;
    let ir = compile("ctrl_auth.rbst", src).unwrap();
    let idx = ir.routes.iter().find(|r| r.method == HttpMethod::Get && r.path == "/posts").unwrap();
    assert!(idx.auth_guard.require_auth);
    assert_eq!(idx.auth_guard.required_scopes, vec!["posts_read"]);
    assert!(idx.auth_guard.required_roles.is_empty());
    assert_eq!(idx.auth_guard.pack.as_deref(), Some("blog"));

    let create = ir.routes.iter().find(|r| r.method == HttpMethod::Post && r.path == "/posts").unwrap();
    assert!(create.auth_guard.require_auth);
    assert_eq!(create.auth_guard.required_scopes, vec!["posts_read", "posts_write"]);
    assert_eq!(create.auth_guard.required_roles, vec!["author"]);
    assert_eq!(create.auth_guard.pack.as_deref(), Some("blog"));
}

#[test]
fn use_dsl_auth_fragment_sharing_and_defaults() {
    let dir = make_temp_dir("frag");
    let auth_frag = r#"
fragment dsl: :auth do
  auth do
    kernel :auth_core, over: :direct
    principal :account, id: :string, claims: [:sub]
    scope :read
    role :viewer, scopes: [:read]
    oauth2 resource: "https://mcp.example.com", issuer: "https://idp.example.com"
    stdio_auth env: "MCP_SECRET"
  end
  credentials
  secret :session_pepper, env: "SESSION_PEPPER"
end
"#;
    let app_src = r#"
application "frag_app" do
  use_dsl "auth.rbst"
  get "/me", require_role: :viewer do
    render plain: "me"
  end
end
"#;
    std::fs::write(dir.join("auth.rbst"), auth_frag).unwrap();
    let app_path = dir.join("application.rbst");
    std::fs::write(&app_path, app_src).unwrap();

    let ir = compile(app_path.to_str().unwrap(), app_src).unwrap();
    assert!(ir.has_auth());
    assert!(ir.has_credentials());
    let auth = ir.auth.as_ref().unwrap();
    assert_eq!(auth.key_epoch.current, 1);
    assert!(auth.key_epoch.accept_previous);
    assert_eq!(auth.key_epoch.secret_env, "SOKURYU_AUTH_SECRET");
    assert_eq!(auth.token_ttl_secs, 900);
    let oauth = auth.oauth2.as_ref().unwrap();
    assert!(oauth.pkce_s256);
    assert_eq!(oauth.authorize_path, "/oauth/authorize");
    assert_eq!(oauth.token_path, "/oauth/token");
    let creds = ir.credentials.as_ref().unwrap();
    assert_eq!(creds.path, "config/credentials.yml.enc");
    assert_eq!(creds.key_env, "SOKURYU_MASTER_KEY");
    assert_eq!(creds.key_file.as_deref(), Some("config/master.key"));
    assert_eq!(ir.settings.len(), 1);
    assert!(ir.settings[0].secret);
    assert_eq!(ir.routes[0].auth_guard.required_roles, vec!["viewer"]);

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn backward_compat_plain_app_has_no_auth_or_web_crypto() {
    let src = r#"
application "plain" do
  get "/ping" do
    render plain: "pong"
  end
end
"#;
    let ir = compile("plain.rbst", src).unwrap();
    assert!(!ir.has_auth());
    assert!(!ir.has_credentials());
    assert!(!ir.needs_web_crypto());
    assert!(!ir.needs_web_runtime());
    assert!(!ir.routes[0].auth_guard.is_protected());
}

#[test]
fn refuses_invalid_auth_and_credentials_declarations() {
    // E-AUTH-KERNEL-TRANSPORT
    assert_err_code(
        r#"application "a" do
          auth do
            kernel :auth_core, over: :tcp
          end
        end"#,
        "E-AUTH-KERNEL-TRANSPORT",
    );

    // E-AUTH-SCOPE-BIT (>= 64 and negative)
    assert_err_code(
        r#"application "a" do
          auth do
            scope :too_high, bit: 64
          end
        end"#,
        "E-AUTH-SCOPE-BIT",
    );
    assert_err_code(
        r#"application "a" do
          auth do
            scope :neg, bit: -1
          end
        end"#,
        "E-AUTH-SCOPE-BIT",
    );

    // E-AUTH-DUP-SCOPE (duplicate name and duplicate bit)
    assert_err_code(
        r#"application "a" do
          auth do
            scope :read, bit: 0
            scope :read, bit: 1
          end
        end"#,
        "E-AUTH-DUP-SCOPE",
    );
    assert_err_code(
        r#"application "a" do
          auth do
            scope :read, bit: 2
            scope :write, bit: 2
          end
        end"#,
        "E-AUTH-DUP-SCOPE",
    );

    // E-AUTH-DUP-ROLE
    assert_err_code(
        r#"application "a" do
          auth do
            scope :read
            role :admin, scopes: [:read]
            role :admin, scopes: [:read]
          end
        end"#,
        "E-AUTH-DUP-ROLE",
    );

    // E-AUTH-UNKNOWN-SCOPE (in role and on route)
    assert_err_code(
        r#"application "a" do
          auth do
            scope :read
            role :admin, scopes: [:read, :nope]
          end
        end"#,
        "E-AUTH-UNKNOWN-SCOPE",
    );
    assert_err_code(
        r#"application "a" do
          auth do
            scope :read
          end
          get "/x", require_scope: :ghost do
            render plain: "x"
          end
        end"#,
        "E-AUTH-UNKNOWN-SCOPE",
    );

    // E-AUTH-UNKNOWN-ROLE
    assert_err_code(
        r#"application "a" do
          auth do
            scope :read
            role :viewer, scopes: [:read]
          end
          get "/x", require_role: :boss do
            render plain: "x"
          end
        end"#,
        "E-AUTH-UNKNOWN-ROLE",
    );

    // E-AUTH-KEY-EPOCH, E-AUTH-TOKEN-TTL, E-AUTH-RATE-LIMIT, E-AUTH-AUDIT
    assert_err_code(r#"application "a" do auth do key_epoch current: 0 end end"#, "E-AUTH-KEY-EPOCH");
    assert_err_code(r#"application "a" do auth do token_ttl 0 end end"#, "E-AUTH-TOKEN-TTL");
    assert_err_code(r#"application "a" do auth do rate_limit burst: 0, refill_per_sec: 1 end end"#, "E-AUTH-RATE-LIMIT");
    assert_err_code(r#"application "a" do auth do audit :xml end end"#, "E-AUTH-AUDIT");

    // E-AUTH-OAUTH-PKCE
    assert_err_code(
        r#"application "a" do
          auth do
            oauth2 resource: "https://api.example.com", issuer: "https://idp.example.com", pkce: :plain
          end
        end"#,
        "E-AUTH-OAUTH-PKCE",
    );
    assert_err_code(
        r#"application "a" do
          auth do
            oauth2 resource: "https://api.example.com", issuer: "https://idp.example.com", pkce: false
          end
        end"#,
        "E-AUTH-OAUTH-PKCE",
    );

    // E-AUTH-REQUIRED
    assert_err_code(
        r#"application "a" do
          get "/secret", require_auth: true do
            render plain: "no"
          end
        end"#,
        "E-AUTH-REQUIRED",
    );

    // E-SECRET-NO-DEFAULT
    assert_err_code(
        r#"application "a" do
          secret :api_token, env: "API_TOKEN", default: "hardcoded"
        end"#,
        "E-SECRET-NO-DEFAULT",
    );

    // E-CREDS-PATH (traversal and absolute)
    assert_err_code(r#"application "a" do credentials path: "../secrets.yml.enc" end"#, "E-CREDS-PATH");
    assert_err_code(r#"application "a" do credentials path: "/etc/secrets.yml.enc" end"#, "E-CREDS-PATH");
    assert_err_code(r#"application "a" do credentials key_file: "../master.key" end"#, "E-CREDS-PATH");
}
