//! Compile-time dep-bloat checks and live `RUSTFLAGS=-Dwarnings --locked --offline` Rails 7 + ActionCable WebSocket oracle tests (Wave CP4).

use r2r_axum::{compile, emit, lockfile};
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};

static TMP_COUNTER: AtomicUsize = AtomicUsize::new(0);

fn make_temp_dir(prefix: &str) -> PathBuf {
    let id = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("r2r_axum_cp4_{prefix}_{}_{}", std::process::id(), id));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn plain_app_has_zero_cable_and_rails_crypto_bloat() {
    let ir = compile(
        "plain.rbst",
        "application \"plain\" do\n  get \"/\" do\n    text(\"ok\")\n  end\nend\n",
    )
    .expect("plain app must compile");
    let files = emit::files(&ir);
    assert!(!files.contains_key("src/cable.rs"), "plain app must not emit src/cable.rs");
    assert!(!files.contains_key("src/rails_crypto.rs"), "plain app must not emit src/rails_crypto.rs");
    let toml = &files["Cargo.toml"];
    assert!(!toml.contains("\"ws\""), "plain app must not enable axum ws feature: {toml}");
    assert!(!toml.contains("tokio-tungstenite"), "plain app must not depend on tokio-tungstenite: {toml}");
    assert!(!toml.contains("bcrypt"), "plain app must not depend on bcrypt: {toml}");
    assert!(!toml.contains("ring"), "plain app must not depend on ring: {toml}");
    assert!(!toml.contains("base64"), "plain app must not depend on base64: {toml}");
}

#[test]
fn campfire_like_cable_and_rails_crypto_deps_and_lockfile() {
    let src = r##"
application "campfire_probe" do
  setting :secret_key, env: "SECRET_KEY_BASE", default: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef", secret: true
  cookies secret: :secret_key, format: :rails7

  cable "/cable", authenticate_with: :user do
    channel "PresenceChannel", room_param: :room_id do
      stream_for { |room_id| "presence:#{room_id}" }
    end
    channel "TypingNotificationsChannel", room_param: :room_id do
      perform :start do |user, room_id|
        broadcast_to({ action: "start", user: { id: user.id, name: user.name }, room_id: room_id })
      end
    end
    channel "RoomMessagesChannel", room_param: :room_id
    channel "Turbo::StreamsChannel", signed_stream: :secret_key
    channel "ReadRoomsChannel" do
      stream_from { |user| "read_rooms:#{user.id}" }
    end
    channel "UnreadRoomsChannel" do
      stream_from { |user| "unread_rooms:#{user.id}" }
    end
    channel "HeartbeatChannel"
  end

  post "/tokens" do
    sid = rails_signed_id_for(42, purpose: "join", secret: :secret_key)
    sgid = rails_signed_global_id("Room", 7, app: "campfire", secret: :secret_key)
    stream = turbo_signed_stream_name("room", 7, secret: :secret_key)
    gid = global_id_param("User", 42, app: "campfire")
    digest = bcrypt_hash("secret")
    ok = bcrypt_verify("secret", digest)
    render json: { sid: sid, sgid: sgid, stream: stream, gid: gid, ok: ok }
  end
end
"##;
    let ir = compile("campfire_probe.rbst", src).expect("campfire probe must compile");
    let files = emit::files(&ir);
    assert!(files.contains_key("src/cable.rs"));
    assert!(files.contains_key("src/rails_crypto.rs"));
    assert!(files.contains_key("Cargo.lock"), "CP4 app must emit pinned Cargo.lock");
    let toml = &files["Cargo.toml"];
    assert!(toml.contains("\"ws\""), "cable app must enable axum ws feature: {toml}");
    assert!(toml.contains("futures-util = { version = \"0.3\", default-features = false, features = [\"alloc\", \"sink\"] }"), "missing futures-util sink: {toml}");
    assert!(toml.contains("bcrypt = \"0.17\""), "missing bcrypt dep: {toml}");
    assert!(toml.contains("ring = \"0.17\""), "missing ring dep: {toml}");
    assert!(toml.contains("base64 = \"0.22\""), "missing base64 dep: {toml}");
    assert!(!toml.contains("tokio-tungstenite"), "emitted Cargo.toml must not directly add tokio-tungstenite: {toml}");
    let lock = &files["Cargo.lock"];
    assert!(lock.contains("name = \"tokio-tungstenite\"\n"));
    assert!(lock.contains("name = \"futures-sink\"\n"));
    assert!(lock.contains("name = \"bcrypt\"\nversion = \"0.17.1\""));
    assert!(lock.contains("name = \"base64\"\nversion = \"0.22.1\""));
    for rel in ["src/cable.rs", "src/rails_crypto.rs"] {
        let body = &files[rel];
        assert!(!body.contains("unsafe "), "unsafe code found in {rel}");
    }
    let mixed = compile(
        "mixed_cookie.rbst",
        "application \"mixed\" do\n  use_layer :format_extension\n  cookies format: :hmac\n  cable \"/cable\" do\n    channel \"HeartbeatChannel\"\n  end\n  post \"/set\" do\n    set_cookie :alt, \"ok\", format: :rails7\n    text(\"ok\")\n  end\nend\n",
    ).expect("mixed cookie + format_extensions app must compile");
    let mfiles = emit::files(&mixed);
    assert!(mfiles.contains_key("src/rails_crypto.rs"), "per-call format: :rails7 must emit src/rails_crypto.rs");
    assert!(mfiles["src/web_runtime.rs"].contains("sign_rails7_cookie_with_exp"), "mixed app must wire rails7 cookie dispatch");
    assert!(mfiles["src/layers.rs"].contains("\"/cable\""), "format_extension layer must register cable path");
}

#[test]
fn cp4_live_rails_crypto_bcrypt_and_cable_websocket_oracle() {
    let src = r##"
application "cp4_oracle_app" do
  setting :secret_key, env: "SECRET_KEY_BASE", default: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef", secret: true
  cookies secret: :secret_key, format: :rails7
  database :sqlite, path: "cp4_oracle.db"
  table :memberships do
    column :id, :bigint, primary_key: true
    column :room_id, :bigint
    column :user_id, :bigint
    column :connected, :bigint
  end
  query :room_for_user, args: { room_id: :i64, user_id: :i64 }, returns: :i64, sql: "SELECT COUNT(*) FROM memberships WHERE room_id = :room_id AND user_id = :user_id"
  execute :connect_membership, args: { room_id: :i64, user_id: :i64 }, sql: "UPDATE memberships SET connected = 1 WHERE room_id = :room_id AND user_id = :user_id"
  execute :seed_membership, args: { room_id: :i64, user_id: :i64 }, sql: "INSERT INTO memberships (room_id, user_id, connected) VALUES (:room_id, :user_id, 0)"
  query :membership_connected, args: { room_id: :i64, user_id: :i64 }, returns: :i64, sql: "SELECT connected FROM memberships WHERE room_id = :room_id AND user_id = :user_id"

  cable "/cable", authenticate_with: :user do
    channel "PresenceChannel", room_param: :room_id do
      stream_for { |room_id| "presence:#{room_id}" }
      after_subscribe do |user, room_id|
        broadcast_to({ event: "joined", user: user.name, room_id: room_id })
      end
    end
    channel "TypingNotificationsChannel", room_param: :room_id do
      perform :start do |user, room_id|
        broadcast_to({ action: "start", user: { id: user.id, name: user.name }, room_id: room_id })
      end
    end
    channel "RoomMessagesChannel", signed_stream: :secret_key, member_of: :room_for_user, on_subscribe: :connect_membership
    channel "Turbo::StreamsChannel", signed_stream: :secret_key
    channel "ReadRoomsChannel" do
      stream_from { |user| "read_rooms:#{user.id}" }
    end
    channel "HeartbeatChannel"
  end

  post "/login" do
    val = params[:user] || "42:Alice"
    set_cookie :session_token, val, permanent: true
    text("logged-in")
  end

  get "/me" do
    u = cookie(:session_token) || "guest"
    text(u)
  end

  get "/strict_id/:token" do
    uid = find_signed!(params[:token], purpose: "join", secret: :secret_key)
    text("user:#{uid}")
  end

  post "/broadcast_msg" do
    room_id = params[:room_id] || "7"
    body = params[:body] || "hello"
    broadcast_append_to("room", room_id, target: "messages", html: "<article>#{body}</article>", maintain_scroll: true)
    head :no_content
  end

  post "/pw_check" do
    digest = Bcrypt.hash("s3cr3t")
    ok = Bcrypt.verify("s3cr3t", digest)
    render json: { ok: ok }
  end
end
"##;
    let ir = compile("cp4_oracle.rbst", src).expect("CP4 oracle app must compile");
    let mut files = emit::files(&ir);
    assert!(files.contains_key("Cargo.lock"));
    assert!(!files["Cargo.toml"].contains("tokio-tungstenite"));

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
    let ws_dev = "\n[dev-dependencies]\ntokio-tungstenite = \"0.29\"\n";
    let ws_idx = toml_entry.find("[workspace]").unwrap();
    toml_entry.insert_str(ws_idx, ws_dev);

    let test_lock = lockfile::pin_with_dep_specs("cp4_oracle_app", &ir.version, &dep_refs, false)
        .expect("test lockfile with tokio-tungstenite must pin");
    files.insert("Cargo.lock".to_string(), test_lock);
    files.get_mut("src/main.rs").unwrap().push_str(CP4_LIVE_ORACLE_TESTS);

    let out_dir = make_temp_dir("emitted_crate");
    for (rel, content) in &files {
        let full = out_dir.join(rel);
        if let Some(parent) = full.parent() {
            std::fs::create_dir_all(parent).unwrap();
        }
        std::fs::write(full, content).unwrap();
    }

    let target_dir = std::env::var_os("CARGO_TARGET_DIR")
        .map(|d| PathBuf::from(d).join("axum_emitted_cp4_cable"))
        .unwrap_or_else(|| std::env::temp_dir().join("r2r_axum_emitted_cp4_cable"));
    let test_out = Command::new("cargo")
        .current_dir(&out_dir)
        .args(["test", "--locked", "--offline", "--manifest-path"])
        .arg(out_dir.join("Cargo.toml"))
        .arg("--target-dir")
        .arg(&target_dir)
        .env("RUSTFLAGS", "-Dwarnings")
        .output()
        .expect("cargo test should run");
    let _ = std::fs::remove_dir_all(&out_dir);
    assert!(
        test_out.status.success(),
        "CP4 emitted crate failed RUSTFLAGS=-Dwarnings cargo test --locked --offline:\nSTDOUT:\n{}\nSTDERR:\n{}",
        String::from_utf8_lossy(&test_out.stdout),
        String::from_utf8_lossy(&test_out.stderr),
    );
}

const CP4_LIVE_ORACLE_TESTS: &str = r##"
#[cfg(test)]
mod cp4_oracle {
    use super::*;
    use futures_util::{SinkExt as _, StreamExt as _};
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    use tokio_tungstenite::tungstenite::client::IntoClientRequest as _;
    use tokio_tungstenite::tungstenite::Message as WsMsg;

    const TEST_SECRET: &[u8] = b"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    fn init_keys_once() {
        let _ = web_runtime::init_web_keys_from_bytes(TEST_SECRET);
    }

    fn sign_custom_rails7_payload(secret: &[u8], envelope_json: &str) -> String {
        let mut key = [0u8; 64];
        ring::pbkdf2::derive(
            ring::pbkdf2::PBKDF2_HMAC_SHA256,
            std::num::NonZeroU32::new(1_000).unwrap(),
            b"signed cookie",
            secret,
            &mut key,
        );
        let data_b64 = base64::Engine::encode(
            &base64::engine::general_purpose::STANDARD,
            envelope_json.as_bytes(),
        );
        let hkey = ring::hmac::Key::new(ring::hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, &key);
        let sig = ring::hmac::sign(&hkey, data_b64.as_bytes());
        let hex: String = sig.as_ref().iter().map(|b| format!("{b:02x}")).collect();
        rails_crypto::rack_quote(&format!("{data_b64}--{hex}"))
    }

    async fn raw_http(addr: std::net::SocketAddr, req: &str) -> String {
        let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        stream.write_all(req.as_bytes()).await.unwrap();
        let mut buf = Vec::new();
        stream.read_to_end(&mut buf).await.unwrap();
        String::from_utf8_lossy(&buf).into_owned()
    }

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

    #[test]
    fn rails7_cookie_wire_format_and_security_oracle() {
        init_keys_once();
        assert!(web_runtime::COOKIE_FORMAT_RAILS7);
        let val = "42:Alice <admin> & Co";
        let signed = web_runtime::sign_cookie_value("session_token", val).unwrap();
        let unquoted = rails_crypto::rack_unquote(&signed).unwrap();
        let (b64_part, hex_sig) = unquoted.split_once("--").expect("must use -- separator");
        assert_eq!(hex_sig.len(), 40, "Rails 7 cookie HMAC-SHA1 must be 40 hex chars");
        let env_bytes = base64::Engine::decode(&base64::engine::general_purpose::STANDARD, b64_part).unwrap();
        let env_str = String::from_utf8(env_bytes).unwrap();
        let env_json: serde_json::Value = serde_json::from_str(&env_str).unwrap();
        assert_eq!(env_json["_rails"]["pur"], "cookie.session_token");
        let msg_b64 = env_json["_rails"]["message"].as_str().unwrap();
        let msg_raw = String::from_utf8(base64::Engine::decode(&base64::engine::general_purpose::STANDARD, msg_b64).unwrap()).unwrap();
        assert!(msg_raw.contains("\\u003cadmin\\u003e"), "expected escaped HTML in message: {msg_raw}");
        assert!(msg_raw.contains("\\u0026"), "expected escaped ampersand in message: {msg_raw}");
        assert_eq!(web_runtime::verify_signed_cookie("session_token", &signed).as_deref(), Some(val));
        assert_eq!(web_runtime::verify_signed_cookie("other_cookie", &signed), None);
        let mut tampered = signed.clone();
        tampered.pop();
        tampered.push(if signed.ends_with('0') { '1' } else { '0' });
        assert_eq!(web_runtime::verify_signed_cookie("session_token", &tampered), None);
        let expired_env = format!(
            "{{\"_rails\":{{\"message\":\"{msg_b64}\",\"exp\":\"2000-01-01T00:00:00.000Z\",\"pur\":\"cookie.session_token\"}}}}"
        );
        let expired_raw = sign_custom_rails7_payload(TEST_SECRET, &expired_env);
        assert_eq!(rails_crypto::verify_rails7_cookie(TEST_SECRET, "session_token", &expired_raw), None);
        let bad_exp_env = format!(
            "{{\"_rails\":{{\"message\":\"{msg_b64}\",\"exp\":123456,\"pur\":\"cookie.session_token\"}}}}"
        );
        let bad_exp_raw = sign_custom_rails7_payload(TEST_SECRET, &bad_exp_env);
        assert_eq!(rails_crypto::verify_rails7_cookie(TEST_SECRET, "session_token", &bad_exp_raw), None);
        let legacy_raw = sign_custom_rails7_payload(TEST_SECRET, "\"legacy-session-ok\"");
        assert_eq!(rails_crypto::verify_rails7_cookie(TEST_SECRET, "session_token", &legacy_raw).as_deref(), Some("legacy-session-ok"));
        assert!(rails_crypto::parse_iso8601_utc_ms("2024-02-29T12:00:00Z").is_some());
        assert!(rails_crypto::parse_iso8601_utc_ms("2025-02-29T12:00:00Z").is_none());
        assert!(rails_crypto::parse_iso8601_utc_ms("2026-13-01T00:00:00Z").is_none());
        assert!(rails_crypto::parse_iso8601_utc_ms("2026-01-32T00:00:00Z").is_none());
        assert!(rails_crypto::parse_iso8601_utc_ms("2026-01-01T00:00:€Z").is_none());
    }

    #[test]
    fn signed_ids_global_ids_and_turbo_stream_names_oracle() {
        let tok = rails_crypto::rails_signed_id_for(TEST_SECRET, 42, "join");
        assert_eq!(rails_crypto::find_signed(TEST_SECRET, &tok, "join", false), Some(42));
        assert_eq!(rails_crypto::find_signed(TEST_SECRET, &tok, "wrong", false), None);
        let bad_tok = format!("{tok}0");
        assert_eq!(rails_crypto::find_signed(TEST_SECRET, &bad_tok, "join", false), None);

        let exp_ok = rails_crypto::rails_signed_id_for_expiring(TEST_SECRET, 99, "invite", 300);
        assert_eq!(rails_crypto::find_signed(TEST_SECRET, &exp_ok, "invite", false), None);
        assert_eq!(rails_crypto::find_signed(TEST_SECRET, &exp_ok, "invite", true), Some(99));
        let exp_past = rails_crypto::rails_signed_id_for_expiring(TEST_SECRET, 99, "invite", -10);
        assert_eq!(rails_crypto::find_signed(TEST_SECRET, &exp_past, "invite", true), None);

        let sgid = rails_crypto::rails_signed_global_id(TEST_SECRET, "Room", 7, "campfire", "default");
        let (_sg_b64, sg_sig) = sgid.split_once("--").unwrap();
        assert_eq!(sg_sig.len(), 40, "signed GlobalID must use 40-char HMAC-SHA1");
        assert_eq!(
            rails_crypto::find_rails_signed_global_id(TEST_SECRET, &sgid, "default"),
            Some(("campfire".to_string(), "Room".to_string(), 7)),
        );
        assert_eq!(rails_crypto::find_rails_signed_global_id(TEST_SECRET, &sgid, "other"), None);

        let signed_stream = rails_crypto::turbo_signed_stream_name(TEST_SECRET, &["room".to_string(), "7".to_string()]);
        let (_ts_b64, ts_sig) = signed_stream.split_once("--").unwrap();
        assert_eq!(ts_sig.len(), 64, "turbo signed stream must use 64-char HMAC-SHA256");
        assert_eq!(rails_crypto::verify_turbo_signed_stream_name(TEST_SECRET, &signed_stream).as_deref(), Some("room:7"));
        assert_eq!(rails_crypto::verify_turbo_signed_stream_name(TEST_SECRET, &format!("{signed_stream}x")), None);
    }

    #[tokio::test]
    async fn bcrypt_cost12_and_dummy_digest_oracle() {
        let dummy_res = bcrypt::verify("not-matching", rails_crypto::DUMMY_BCRYPT_DIGEST);
        assert_eq!(dummy_res.expect("DUMMY_BCRYPT_DIGEST must be valid cost-12 hash"), false);
        let digest = rails_crypto::bcrypt_hash("hunter2").await.unwrap();
        assert!(digest.starts_with("$2b$12$"), "expected $2b$12$ digest, got {digest}");
        assert!(rails_crypto::bcrypt_verify("hunter2", &digest).await);
        assert!(!rails_crypto::bcrypt_verify("wrong", &digest).await);
        assert!(!rails_crypto::bcrypt_verify("hunter2", "").await);
        assert!(!rails_crypto::bcrypt_verify("hunter2", "corrupt").await);
        assert!(!rails_crypto::bcrypt_verify("hunter2", "$2b$12$corrupt").await);
        let long_utf8 = "pässwörd🔥".repeat(12);
        let long_digest = rails_crypto::bcrypt_hash(&long_utf8).await.unwrap();
        assert!(rails_crypto::bcrypt_verify(&long_utf8, &long_digest).await);
    }

    #[tokio::test]
    async fn live_action_cable_websocket_and_http_loopback_oracle() {
        init_keys_once();
        let mut db_handle = db::open_db().await.unwrap();
        db::run_migrations(&mut db_handle).await.unwrap();
        db::prepare_all_queries(&mut db_handle).await.unwrap();
        db::seed_membership(&db_handle, &db::SeedMembershipParams { room_id: 7, user_id: 42 }).await.unwrap();
        let db = std::sync::Arc::new(db_handle);
        let db_srv = db.clone();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let _ = axum::serve(listener, routes::router(db_srv)).await;
        });

        let login_res = raw_http(
            addr,
            "POST /login HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 13\r\nConnection: close\r\n\r\nuser=42:Alice",
        ).await;
        assert!(login_res.contains("200 OK"), "login failed: {login_res}");
        assert!(login_res.contains("Max-Age=631139040"), "permanent cookie must emit Max-Age=631139040: {login_res}");

        let valid_sid = rails_crypto::rails_signed_id_for(TEST_SECRET, 42, "join");
        let ok_res = raw_http(addr, &format!("GET /strict_id/{valid_sid} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")).await;
        assert!(ok_res.contains("200 OK") && ok_res.contains("user:42"), "strict_id valid failed: {ok_res}");
        let bad_res = raw_http(addr, "GET /strict_id/tampered--0000 HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n").await;
        assert!(bad_res.contains("404 Not Found"), "find_signed! invalid must return 404: {bad_res}");

        let ws_url = format!("ws://{addr}/cable");
        let mut unauth_req = ws_url.as_str().into_client_request().unwrap();
        unauth_req.headers_mut().insert("sec-websocket-protocol", "actioncable-v1-json".parse().unwrap());
        unauth_req.headers_mut().insert("x-cable-user", "99:Spoofed".parse().unwrap());
        let (mut unauth_ws, _) = tokio_tungstenite::connect_async(unauth_req).await.unwrap();
        let unauth_txt = next_text(&mut unauth_ws).await;
        assert_eq!(unauth_txt, "{\"type\":\"disconnect\",\"reason\":\"unauthorized\",\"reconnect\":false}");

        let alice_cookie = web_runtime::sign_cookie_value("session_token", "42:Alice <admin> & Co").unwrap();
        let mut req_a = ws_url.as_str().into_client_request().unwrap();
        req_a.headers_mut().insert("sec-websocket-protocol", "actioncable-v1-json".parse().unwrap());
        req_a.headers_mut().insert("cookie", format!("session_token={alice_cookie}").parse().unwrap());
        let (mut ws_a, resp_a) = tokio_tungstenite::connect_async(req_a).await.unwrap();
        assert_eq!(resp_a.headers().get("sec-websocket-protocol").unwrap().to_str().unwrap(), "actioncable-v1-json");
        assert_eq!(next_text(&mut ws_a).await, "{\"type\":\"welcome\"}");

        let hb_id = "{\"channel\":\"HeartbeatChannel\"}";
        let hb_sub = serde_json::json!({ "command": "subscribe", "identifier": hb_id }).to_string();
        ws_a.send(WsMsg::Text(hb_sub.clone().into())).await.unwrap();
        let hb_confirm: serde_json::Value = serde_json::from_str(&next_text(&mut ws_a).await).unwrap();
        assert_eq!(hb_confirm["type"], "confirm_subscription");
        ws_a.send(WsMsg::Text(hb_sub.into())).await.unwrap();
        let ghost_sub = serde_json::json!({ "command": "subscribe", "identifier": "{\"channel\":\"GhostChannel\"}" }).to_string();
        ws_a.send(WsMsg::Text(ghost_sub.into())).await.unwrap();
        let ghost_resp: serde_json::Value = serde_json::from_str(&next_text(&mut ws_a).await).unwrap();
        assert_eq!(ghost_resp["type"], "reject_subscription", "duplicate subscribe must not emit second confirm");

        let bad_turbo_id = serde_json::json!({ "channel": "Turbo::StreamsChannel", "signed_stream_name": "tampered--00" }).to_string();
        ws_a.send(WsMsg::Text(serde_json::json!({ "command": "subscribe", "identifier": bad_turbo_id }).to_string().into())).await.unwrap();
        let bad_turbo_resp: serde_json::Value = serde_json::from_str(&next_text(&mut ws_a).await).unwrap();
        assert_eq!(bad_turbo_resp["type"], "reject_subscription");

        let valid_stream = rails_crypto::turbo_signed_stream_name(TEST_SECRET, &["room".to_string(), "7".to_string()]);
        let ok_turbo_id = serde_json::json!({ "channel": "Turbo::StreamsChannel", "signed_stream_name": valid_stream }).to_string();
        ws_a.send(WsMsg::Text(serde_json::json!({ "command": "subscribe", "identifier": ok_turbo_id }).to_string().into())).await.unwrap();
        let ok_turbo_resp: serde_json::Value = serde_json::from_str(&next_text(&mut ws_a).await).unwrap();
        assert_eq!(ok_turbo_resp["type"], "confirm_subscription");
        assert!(cable::cable_subscribers("room:7"));

        let bob_cookie = web_runtime::sign_cookie_value("session_token", "99:Bob").unwrap();
        let mut req_b = ws_url.as_str().into_client_request().unwrap();
        req_b.headers_mut().insert("sec-websocket-protocol", "actioncable-v1-json".parse().unwrap());
        req_b.headers_mut().insert("cookie", format!("session_token={bob_cookie}").parse().unwrap());
        let (mut ws_b, _) = tokio_tungstenite::connect_async(req_b).await.unwrap();
        assert_eq!(next_text(&mut ws_b).await, "{\"type\":\"welcome\"}");

        let pres_id = "{\"channel\":\"PresenceChannel\",\"room_id\":7}";
        ws_a.send(WsMsg::Text(serde_json::json!({ "command": "subscribe", "identifier": pres_id }).to_string().into())).await.unwrap();
        assert_eq!(serde_json::from_str::<serde_json::Value>(&next_text(&mut ws_a).await).unwrap()["type"], "confirm_subscription");
        let pres_evt: serde_json::Value = serde_json::from_str(&next_text(&mut ws_a).await).unwrap();
        assert_eq!(pres_evt["message"]["event"], "joined");
        assert!(cable::cable_subscribers("presence:7"), "stream_for must not double-prefix presence:7");

        let gid_room = rails_crypto::global_id_param("Room", 7, "campfire");
        let signed_room = rails_crypto::turbo_signed_stream_name(TEST_SECRET, &[gid_room]);
        let rm_id = serde_json::json!({ "channel": "RoomMessagesChannel", "signed_stream_name": signed_room }).to_string();
        ws_a.send(WsMsg::Text(serde_json::json!({ "command": "subscribe", "identifier": rm_id }).to_string().into())).await.unwrap();
        assert_eq!(serde_json::from_str::<serde_json::Value>(&next_text(&mut ws_a).await).unwrap()["type"], "confirm_subscription");
        assert_eq!(db::membership_connected(&db, &db::MembershipConnectedParams { room_id: 7, user_id: 42 }).await.unwrap(), 1, "on_subscribe must mark membership connected");
        ws_b.send(WsMsg::Text(serde_json::json!({ "command": "subscribe", "identifier": rm_id }).to_string().into())).await.unwrap();
        assert_eq!(serde_json::from_str::<serde_json::Value>(&next_text(&mut ws_b).await).unwrap()["type"], "reject_subscription", "non-member must be rejected by member_of on signed_stream");

        let typing_id = "{\"channel\":\"TypingNotificationsChannel\",\"room_id\":7}";
        let typing_sub = serde_json::json!({ "command": "subscribe", "identifier": typing_id }).to_string();
        ws_a.send(WsMsg::Text(typing_sub.clone().into())).await.unwrap();
        assert_eq!(serde_json::from_str::<serde_json::Value>(&next_text(&mut ws_a).await).unwrap()["type"], "confirm_subscription");
        ws_b.send(WsMsg::Text(typing_sub.into())).await.unwrap();
        assert_eq!(serde_json::from_str::<serde_json::Value>(&next_text(&mut ws_b).await).unwrap()["type"], "confirm_subscription");

        let start_msg = serde_json::json!({ "command": "message", "identifier": typing_id, "data": "{\"action\":\"start\"}" }).to_string();
        ws_a.send(WsMsg::Text(start_msg.into())).await.unwrap();
        let b_raw = next_text(&mut ws_b).await;
        assert!(b_raw.contains("\\u003cadmin\\u003e"), "expected ActiveSupport HTML escaping on WS frame: {b_raw}");
        assert!(b_raw.contains("\\u0026"), "expected ActiveSupport & escaping on WS frame: {b_raw}");
        let b_json: serde_json::Value = serde_json::from_str(&b_raw).unwrap();
        assert_eq!(b_json["message"]["action"], "start");
        assert_eq!(b_json["message"]["user"]["name"], "Alice <admin> & Co");
        let _ = next_text(&mut ws_a).await;

        let bcast_res = raw_http(
            addr,
            "POST /broadcast_msg HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 20\r\nConnection: close\r\n\r\nroom_id=7&body=hello",
        ).await;
        assert!(bcast_res.contains("204 No Content"), "broadcast route failed: {bcast_res}");
        let turbo_raw = next_text(&mut ws_a).await;
        let turbo_json: serde_json::Value = serde_json::from_str(&turbo_raw).unwrap();
        assert_eq!(
            turbo_json["message"].as_str().unwrap(),
            "<turbo-stream maintain_scroll=\"true\" action=\"append\" target=\"messages\"><template><article>hello</article></template></turbo-stream>"
        );

        cable::close_remote_connections("42", true);
        let disc_txt = next_text(&mut ws_a).await;
        assert_eq!(disc_txt, "{\"type\":\"disconnect\",\"reason\":\"remote\",\"reconnect\":true}");
        srv.abort();
    }
}
"##;
