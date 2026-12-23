//! Compile-time diagnostics and live \`--locked --offline\` Sokuryu Cable \`connect\` / \`identified_by\` E2E oracle.

use r2r_axum::{compile, emit, lockfile};
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};

use crate::common;

static TMP_COUNTER: AtomicUsize = AtomicUsize::new(0);

fn make_temp_dir(prefix: &str) -> PathBuf {
    let id = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("r2r_axum_r3b_{prefix}_{}_{}", std::process::id(), id));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn compile_err_code(src: &str) -> Option<String> {
    let err = compile("bad_cable.rbst", src).unwrap_err();
    err.diagnostics.first().and_then(|d| d.code.clone())
}

#[test]
fn rejects_invalid_cable_connect_and_identified_by_declarations() {
    assert_eq!(
        compile_err_code(
            "application \"a\" do\n  cable \"/cable\" do\n    identified_by :user_id, :user_id\n  end\nend\n"
        ).as_deref(),
        Some("E-CABLE-DUP-IDENT"),
    );
    assert_eq!(
        compile_err_code(
            "application \"a\" do\n  cable \"/cable\" do\n    identified_by :user_id\n    identified_by :tenant_id, :user_id\n  end\nend\n"
        ).as_deref(),
        Some("E-CABLE-DUP-IDENT"),
    );
    assert_eq!(
        compile_err_code(
            "application \"a\" do\n  cable \"/cable\" do\n    connect do\n      reject_unauthorized_connection\n    end\n    connect do\n      reject_unauthorized_connection\n    end\n  end\nend\n"
        ).as_deref(),
        Some("E-CABLE-DUP-CONNECT"),
    );
    assert_eq!(
        compile_err_code(
            "application \"a\" do\n  cable \"/cable\" do\n    identified_by :current_user\n    connect do\n      self.undeclared_field = \"alice\"\n    end\n  end\nend\n"
        ).as_deref(),
        Some("E-CABLE-UNDECLARED-IDENT"),
    );
    assert_eq!(
        compile_err_code(
            "application \"a\" do\n  cable \"/cable\" do\n    channel \"ChatChannel\" do\n      stream_from do\n        reject_unauthorized_connection\n        \"chat\"\n      end\n    end\n  end\nend\n"
        ).as_deref(),
        Some("E-CABLE-REJECT-SCOPE"),
    );
    assert_eq!(
        compile_err_code(
            "application \"a\" do\n  cable \"/cable\" do\n    channel \"ChatChannel\" do\n      perform :ping do |user|\n        reject_unauthorized_connection\n      end\n    end\n  end\nend\n"
        ).as_deref(),
        Some("E-CABLE-REJECT-SCOPE"),
    );
}

fn write_and_test_crate(name: &str, ir: &r2r_axum::AxumIr, extra_main: &str) {
    let mut files = emit::files(ir);
    let emitted_toml = files["Cargo.toml"].clone();
    let mut dep_pairs: Vec<(String, String)> = Vec::new();
    let mut in_deps = false;
    for line in emitted_toml.lines() {
        let t = line.trim();
        if t.starts_with('[') {
            in_deps = t == "[dependencies]";
            continue;
        }
        if in_deps {
            if let Some((k, v)) = t.split_once('=') {
                dep_pairs.push((k.trim().to_string(), v.trim().to_string()));
            }
        }
    }
    dep_pairs.push(("tokio-tungstenite".to_string(), "\"0.29\"".to_string()));
    let dep_refs: Vec<(&str, &str)> = dep_pairs.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
    let toml_entry = files.get_mut("Cargo.toml").unwrap();
    let ws_idx = toml_entry.find("[workspace]").unwrap();
    toml_entry.insert_str(ws_idx, "\n[dev-dependencies]\ntokio-tungstenite = \"0.29\"\n");
    let test_lock = lockfile::pin_with_dep_specs(name, &ir.version, &dep_refs, false)
        .expect("test lockfile with tokio-tungstenite must pin");
    files.insert("Cargo.lock".to_string(), test_lock);
    files.get_mut("src/main.rs").unwrap().push_str(extra_main);

    let out_dir = make_temp_dir(name);
    for (rel, content) in &files {
        let full = out_dir.join(rel);
        if let Some(parent) = full.parent() {
            std::fs::create_dir_all(parent).unwrap();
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
    let _ = std::fs::remove_dir_all(&out_dir);
    assert!(
        test_out.status.success(),
        "{name} failed RUSTFLAGS=-Dwarnings cargo test --locked:\nSTDOUT:\n{}\nSTDERR:\n{}",
        String::from_utf8_lossy(&test_out.stdout),
        String::from_utf8_lossy(&test_out.stderr),
    );
}

#[test]
fn cable_connect_minimal_without_web_runtime_compiles_and_runs() {
    let src = r##"
application "r3b_minimal_cable" do
  cable "/cable" do
    identified_by :current_user, :tenant_id

    connect do
      tok = params[:token] || header("X-Cable-Token") || cookies[:cable_raw]
      reject_unauthorized_connection if tok.blank?
      if tok == "banned"
        reject_unauthorized_connection(status: 403)
      end
      self.current_user = tok
      self.tenant_id = header("X-Tenant") || "public"
    end

    channel "EchoChannel" do
      stream_from { "tenant:#{tenant_id}:user:#{current_user}" }
    end
  end

  get "/up" do
    text("ok")
  end
end
"##;
    let ir = compile("r3b_minimal.rbst", src).expect("minimal connect app must compile");
    let files = emit::files(&ir);
    assert!(!files.contains_key("src/web_runtime.rs"), "app without cookies/session must not emit web_runtime.rs");
    write_and_test_crate("r3b_minimal_cable", &ir, MINIMAL_LIVE_ORACLE);
}

#[test]
fn r3b_live_cable_connect_handshake_and_identified_by_oracle() {
    let src = r##"
application "r3b_cable_oracle" do
  setting :secret_key, env: "SECRET_KEY_BASE", default: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef", secret: true
  cookies secret: :secret_key, format: :rails7
  database :sqlite, path: "r3b_cable_oracle.db"

  table :users do
    column :id, :bigint, primary_key: true
    column :name, :string
    column :tenant_id, :string
    column :token, :string
    column :banned, :bool
  end

  record :CableUserRow do
    field :id, :i64
    field :name, :string
    field :tenant_id, :string
    field :token, :string
    field :banned, :bool
  end

  query :find_cable_user, args: { token: :string }, returns: :CableUserRow?, sql: "SELECT id, name, tenant_id, token, banned FROM users WHERE token = :token"
  execute :seed_cable_user, args: { name: :string, tenant_id: :string, token: :string, banned: :bool }, sql: "INSERT INTO users (name, tenant_id, token, banned) VALUES (:name, :tenant_id, :token, :banned)"

  cable "/cable" do
    identified_by :current_user, :tenant_id

    connect do
      tok = params[:token] || signed_cookie("cable_token") || encrypted_cookie("cable_enc") || header("X-Cable-Token")
      reject_unauthorized_connection if tok.blank?
      u = db.find_cable_user(token: tok)
      reject_unauthorized_connection unless u.present?
      if u.banned
        reject_unauthorized_connection status: 403
      end
      self.current_user = u.name
      self.tenant_id = u.tenant_id
    end

    channel "TenantChatChannel" do
      stream_from { "tenant:#{tenant_id}:user:#{current_user}" }
      perform :ping do |user, data|
        broadcast_to({ pong: data["msg"], tenant: tenant_id, user: current_user })
      end
    end
  end

  get "/up" do
    text("ok")
  end
end
"##;
    let ir = compile("r3b_oracle.rbst", src).expect("R3b cable connect oracle must compile");
    write_and_test_crate("r3b_cable_oracle", &ir, FULL_LIVE_ORACLE);
}

const MINIMAL_LIVE_ORACLE: &str = r##"
#[cfg(test)]
mod r3b_minimal_tests {
    use super::*;
    use futures_util::{SinkExt as _, StreamExt as _};
    use tokio_tungstenite::tungstenite::client::IntoClientRequest as _;
    use tokio_tungstenite::tungstenite::Error as WsErr;
    use tokio_tungstenite::tungstenite::Message as WsMsg;

    #[tokio::test]
    async fn minimal_connect_rejects_and_accepts_over_loopback() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let _srv = tokio::spawn(async move {
            let _ = axum::serve(listener, routes::router()).await;
        });

        let unauth = format!("ws://{addr}/cable").into_client_request().unwrap();
        match tokio_tungstenite::connect_async(unauth).await {
            Err(WsErr::Http(resp)) => assert_eq!(resp.status().as_u16(), 401),
            other => panic!("expected HTTP 401 handshake rejection, got {other:?}"),
        }

        let mut banned_req = format!("ws://{addr}/cable").into_client_request().unwrap();
        banned_req.headers_mut().insert("cookie", "cable_raw=banned".parse().unwrap());
        match tokio_tungstenite::connect_async(banned_req).await {
            Err(WsErr::Http(resp)) => assert_eq!(resp.status().as_u16(), 403),
            other => panic!("expected HTTP 403 handshake rejection, got {other:?}"),
        }

        let mut ok_req = format!("ws://{addr}/cable?token=alice%201").into_client_request().unwrap();
        ok_req.headers_mut().insert("sec-websocket-protocol", "actioncable-v1-json".parse().unwrap());
        ok_req.headers_mut().insert("x-tenant", "acme".parse().unwrap());
        let (mut ws, resp) = tokio_tungstenite::connect_async(ok_req).await.unwrap();
        assert_eq!(resp.status().as_u16(), 101);
        let welcome = ws.next().await.unwrap().unwrap();
        assert_eq!(welcome.into_text().unwrap().as_str(), "{\"type\":\"welcome\"}");

        let sub = serde_json::json!({ "command": "subscribe", "identifier": "{\"channel\":\"EchoChannel\"}" }).to_string();
        ws.send(WsMsg::Text(sub.into())).await.unwrap();
        let confirm: serde_json::Value = serde_json::from_str(ws.next().await.unwrap().unwrap().to_text().unwrap()).unwrap();
        assert_eq!(confirm["type"], "confirm_subscription");
        assert!(cable::cable_subscribers("tenant:acme:user:alice 1"));
    }
}
"##;

const FULL_LIVE_ORACLE: &str = r##"
#[cfg(test)]
mod r3b_full_tests {
    use super::*;
    use futures_util::{SinkExt as _, StreamExt as _};
    use tokio_tungstenite::tungstenite::client::IntoClientRequest as _;
    use tokio_tungstenite::tungstenite::Error as WsErr;
    use tokio_tungstenite::tungstenite::Message as WsMsg;

    const TEST_SECRET: &[u8] = b"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    async fn next_text<S>(ws: &mut S) -> String
    where
        S: futures_util::Stream<Item = Result<WsMsg, tokio_tungstenite::tungstenite::Error>> + Unpin,
    {
        loop {
            let msg = tokio::time::timeout(std::time::Duration::from_secs(5), ws.next())
                .await
                .expect("ws frame timeout")
                .expect("ws stream ended")
                .expect("ws error");
            if let WsMsg::Text(t) = msg {
                return t.to_string();
            }
        }
    }

    #[tokio::test]
    async fn full_connect_sql_signed_cookie_and_broadcast_oracle() {
        let _ = web_runtime::init_web_keys_from_bytes(TEST_SECRET);
        let mut db_handle = db::open_db().await.unwrap();
        db::run_migrations(&mut db_handle).await.unwrap();
        db::prepare_all_queries(&mut db_handle).await.unwrap();
        db::seed_cable_user(&db_handle, &db::SeedCableUserParams {
            name: "alice".to_string(),
            tenant_id: "acme".to_string(),
            token: "alice_tok".to_string(),
            banned: false,
        }).await.unwrap();
        db::seed_cable_user(&db_handle, &db::SeedCableUserParams {
            name: "mallory".to_string(),
            tenant_id: "acme".to_string(),
            token: "banned_tok".to_string(),
            banned: true,
        }).await.unwrap();
        let db = std::sync::Arc::new(db_handle);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let _srv = tokio::spawn(async move {
            let _ = axum::serve(listener, routes::router(db)).await;
        });

        let missing_req = format!("ws://{addr}/cable").into_client_request().unwrap();
        match tokio_tungstenite::connect_async(missing_req).await {
            Err(WsErr::Http(resp)) => assert_eq!(resp.status().as_u16(), 401),
            other => panic!("missing token must return HTTP 401, got {other:?}"),
        }

        let invalid_req = format!("ws://{addr}/cable?token=nope").into_client_request().unwrap();
        match tokio_tungstenite::connect_async(invalid_req).await {
            Err(WsErr::Http(resp)) => assert_eq!(resp.status().as_u16(), 401),
            other => panic!("invalid token must return HTTP 401, got {other:?}"),
        }

        let banned_req = format!("ws://{addr}/cable?token=banned_tok").into_client_request().unwrap();
        match tokio_tungstenite::connect_async(banned_req).await {
            Err(WsErr::Http(resp)) => assert_eq!(resp.status().as_u16(), 403),
            other => panic!("banned user must return HTTP 403, got {other:?}"),
        }

        let signed_tok = web_runtime::sign_cookie_value("cable_token", "alice_tok").unwrap();
        let mut cookie_req = format!("ws://{addr}/cable").into_client_request().unwrap();
        cookie_req.headers_mut().insert("sec-websocket-protocol", "actioncable-v1-json".parse().unwrap());
        cookie_req.headers_mut().insert("cookie", format!("cable_token={signed_tok}").parse().unwrap());
        let (mut ws, resp) = tokio_tungstenite::connect_async(cookie_req).await.unwrap();
        assert_eq!(resp.status().as_u16(), 101);
        assert_eq!(next_text(&mut ws).await, "{\"type\":\"welcome\"}");

        let enc_tok = web_runtime::encrypt_cookie_value("cable_enc", "alice_tok").unwrap();
        let mut enc_req = format!("ws://{addr}/cable").into_client_request().unwrap();
        enc_req.headers_mut().insert("sec-websocket-protocol", "actioncable-v1-json".parse().unwrap());
        enc_req.headers_mut().insert("cookie", format!("cable_enc={enc_tok}").parse().unwrap());
        let (mut ws_enc, enc_resp) = tokio_tungstenite::connect_async(enc_req).await.unwrap();
        assert_eq!(enc_resp.status().as_u16(), 101);
        assert_eq!(next_text(&mut ws_enc).await, "{\"type\":\"welcome\"}");

        let ch_id = "{\"channel\":\"TenantChatChannel\"}";
        ws.send(WsMsg::Text(serde_json::json!({ "command": "subscribe", "identifier": ch_id }).to_string().into())).await.unwrap();
        let confirm: serde_json::Value = serde_json::from_str(&next_text(&mut ws).await).unwrap();
        assert_eq!(confirm["type"], "confirm_subscription");

        cable::broadcast("tenant:acme:user:alice", serde_json::json!({ "hello": "world" }).to_string());
        let pushed: serde_json::Value = serde_json::from_str(&next_text(&mut ws).await).unwrap();
        assert_eq!(pushed["message"]["hello"], "world");

        let ping_data = serde_json::json!({ "action": "ping", "msg": "hi" }).to_string();
        ws.send(WsMsg::Text(serde_json::json!({ "command": "message", "identifier": ch_id, "data": ping_data }).to_string().into())).await.unwrap();
        let pong: serde_json::Value = serde_json::from_str(&next_text(&mut ws).await).unwrap();
        assert_eq!(pong["message"]["pong"], "hi");
        assert_eq!(pong["message"]["tenant"], "acme");
        assert_eq!(pong["message"]["user"], "alice");
    }
}
"##;
