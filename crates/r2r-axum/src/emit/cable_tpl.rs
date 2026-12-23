//! Static ActionCable WebSocket runtime template emitted into `src/cable.rs`.

/// Core ActionCable protocol loop, bounded hub, ActiveSupport escaping, and Turbo stream broadcast helpers.
pub(crate) const CABLE_RUNTIME_TPL: &str = r##"/// Authenticated (or anonymous) ActionCable connection identity.
#[derive(Debug, Clone)]
pub struct CableUser {
    pub id: i64,
    pub key: String,
    pub name: String,
}

/// Outbound control and data frames pushed to a connection task via its bounded channel.
pub enum CableOut {
    Frame(String),
    Disconnect { reason: &'static str, reconnect: bool },
}

/// Live ActionCable connection handle passed into channel admission and callback handlers.
pub struct CableConn {
    pub id: u64,
    pub user: CableUser,
    pub identity: CableIdentity,
    pub tx: tokio::sync::mpsc::Sender<CableOut>,
}

/// Active subscription record stored per connection.
#[derive(Debug, Clone)]
pub struct CableSub {
    pub identifier: String,
    pub channel_class: String,
    pub streams: Vec<String>,
    pub room_id: Option<i64>,
}

/// Parse a verified cookie or session payload into a structured `CableUser`.
pub fn parse_cable_user(raw: &str) -> CableUser {
    let trimmed = raw.trim();
    if trimmed.starts_with('{') {
        if let Ok(v) = serde_json::from_str::<serde_json::Value>(trimmed) {
            let id = v.get("id").and_then(|x| x.as_i64()).unwrap_or(0);
            let key = v
                .get("key")
                .and_then(|x| x.as_str())
                .map(str::to_string)
                .unwrap_or_else(|| if id != 0 { id.to_string() } else { trimmed.to_string() });
            let name = v
                .get("name")
                .and_then(|x| x.as_str())
                .map(str::to_string)
                .unwrap_or_else(|| key.clone());
            return CableUser { id, key, name };
        }
    }
    if let Some((id_part, name_part)) = trimmed.split_once(':') {
        if let Ok(id) = id_part.parse::<i64>() {
            return CableUser { id, key: id.to_string(), name: name_part.to_string() };
        }
    }
    if let Ok(id) = trimmed.parse::<i64>() {
        return CableUser { id, key: id.to_string(), name: id.to_string() };
    }
    CableUser { id: 0, key: trimmed.to_string(), name: trimmed.to_string() }
}

/// ActiveSupport HTML-safe JSON escaping for broadcast frames (`<`, `>`, `&`, line separators).
pub fn cable_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '<' => out.push_str("\\u003c"),
            '>' => out.push_str("\\u003e"),
            '&' => out.push_str("\\u0026"),
            '\u{2028}' => out.push_str("\\u2028"),
            '\u{2029}' => out.push_str("\\u2029"),
            other => out.push(other),
        }
    }
    out
}

fn html_attr_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            other => out.push(other),
        }
    }
    out
}

#[derive(Default)]
struct CableHub {
    next_id: u64,
    conns: std::collections::HashMap<u64, (String, tokio::sync::mpsc::Sender<CableOut>)>,
    streams: std::collections::HashMap<String, Vec<(u64, String)>>,
}

static CABLE_HUB: std::sync::OnceLock<std::sync::Mutex<CableHub>> = std::sync::OnceLock::new();

fn hub() -> &'static std::sync::Mutex<CableHub> {
    CABLE_HUB.get_or_init(|| std::sync::Mutex::new(CableHub::default()))
}

fn hub_register_conn(user_key: String, tx: tokio::sync::mpsc::Sender<CableOut>) -> u64 {
    let mut guard = hub().lock().unwrap_or_else(|e| e.into_inner());
    guard.next_id = guard.next_id.wrapping_add(1).max(1);
    let id = guard.next_id;
    guard.conns.insert(id, (user_key, tx));
    id
}

fn hub_subscribe(conn_id: u64, identifier: &str, streams: &[String]) {
    let mut guard = hub().lock().unwrap_or_else(|e| e.into_inner());
    for s in streams {
        let list = guard.streams.entry(s.clone()).or_default();
        if !list.iter().any(|(cid, id)| *cid == conn_id && id == identifier) {
            list.push((conn_id, identifier.to_string()));
        }
    }
}

fn hub_unsubscribe(conn_id: u64, identifier: &str, streams: &[String]) {
    let mut guard = hub().lock().unwrap_or_else(|e| e.into_inner());
    for s in streams {
        let mut empty = false;
        if let Some(list) = guard.streams.get_mut(s) {
            list.retain(|(cid, id)| !(*cid == conn_id && id == identifier));
            empty = list.is_empty();
        }
        if empty {
            guard.streams.remove(s);
        }
    }
}

fn hub_remove_conn(conn_id: u64) {
    let mut guard = hub().lock().unwrap_or_else(|e| e.into_inner());
    guard.conns.remove(&conn_id);
    guard.streams.retain(|_, list| {
        list.retain(|(cid, _)| *cid != conn_id);
        !list.is_empty()
    });
}

/// Non-blocking broadcast of a JSON payload onto all subscribers of `stream` with ActiveSupport escaping.
pub fn broadcast(stream: &str, json: String) {
    let targets: Vec<(String, tokio::sync::mpsc::Sender<CableOut>)> = {
        let guard = hub().lock().unwrap_or_else(|e| e.into_inner());
        match guard.streams.get(stream) {
            Some(subs) => subs
                .iter()
                .filter_map(|(cid, ident)| {
                    guard.conns.get(cid).map(|(_, tx)| (ident.clone(), tx.clone()))
                })
                .collect(),
            None => return,
        }
    };
    let msg_json = if serde_json::from_str::<serde_json::Value>(&json).is_ok() {
        json
    } else {
        serde_json::to_string(&json).unwrap_or_else(|_| "\"\"".to_string())
    };
    for (identifier, tx) in targets {
        let id_json = serde_json::to_string(&identifier).unwrap_or_else(|_| "\"\"".to_string());
        let raw_frame = format!("{{\"identifier\":{id_json},\"message\":{msg_json}}}");
        let _ = tx.try_send(CableOut::Frame(cable_escape(&raw_frame)));
    }
}

/// Broadcast a `<turbo-stream>` action fragment onto `stream` as a JSON string message.
pub fn broadcast_turbo(
    stream: &str,
    action: &str,
    target: &str,
    html: &str,
    maintain_scroll: bool,
) {
    let esc_action = html_attr_escape(action);
    let esc_target = html_attr_escape(target);
    let ms_attr = if maintain_scroll {
        " maintain_scroll=\"true\""
    } else {
        ""
    };
    let tag = if action == "remove" {
        format!("<turbo-stream{ms_attr} action=\"{esc_action}\" target=\"{esc_target}\"></turbo-stream>")
    } else {
        format!(
            "<turbo-stream{ms_attr} action=\"{esc_action}\" target=\"{esc_target}\"><template>{html}</template></turbo-stream>"
        )
    };
    let msg_json = serde_json::to_string(&tag).unwrap_or_else(|_| "\"\"".to_string());
    broadcast(stream, msg_json);
}

/// Return `true` when at least one active connection is subscribed to any stream.
pub fn cable_any_subscribers() -> bool {
    let guard = hub().lock().unwrap_or_else(|e| e.into_inner());
    guard.streams.values().any(|v| !v.is_empty())
}

/// Return `true` when at least one active connection is subscribed to `stream`.
pub fn cable_subscribers(stream: &str) -> bool {
    let guard = hub().lock().unwrap_or_else(|e| e.into_inner());
    guard.streams.get(stream).is_some_and(|v| !v.is_empty())
}

/// Disconnect all connections matching `user_key` with `reason: "remote"`.
pub fn close_remote_connections(user_key: &str, reconnect: bool) {
    let senders: Vec<tokio::sync::mpsc::Sender<CableOut>> = {
        let guard = hub().lock().unwrap_or_else(|e| e.into_inner());
        guard
            .conns
            .values()
            .filter(|(k, _)| k == user_key)
            .map(|(_, tx)| tx.clone())
            .collect()
    };
    for tx in senders {
        let _ = tx.try_send(CableOut::Disconnect { reason: "remote", reconnect });
    }
}

/// Disconnect all open ActionCable connections with `reason: "server_restart"` on graceful shutdown.
pub fn cable_stop() {
    let senders: Vec<tokio::sync::mpsc::Sender<CableOut>> = {
        let guard = hub().lock().unwrap_or_else(|e| e.into_inner());
        guard.conns.values().map(|(_, tx)| tx.clone()).collect()
    };
    for tx in senders {
        let _ = tx.try_send(CableOut::Disconnect { reason: "server_restart", reconnect: true });
    }
}

fn unix_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn parse_identifier_int(val: &serde_json::Value, key: &str) -> Option<i64> {
    let v = val.get(key)?;
    v.as_i64().or_else(|| v.as_str().and_then(|s| s.parse::<i64>().ok()))
}

fn parse_gid_id(raw: &str) -> Option<i64> {
    let no_q = raw.split('?').next()?;
    let rest = no_q.strip_prefix("gid://")?;
    rest.rsplit('/').next()?.parse::<i64>().ok()
}

fn parse_stream_segment_id(seg: &str) -> Option<i64> {
    let trimmed = seg.trim();
    if let Ok(n) = trimmed.parse::<i64>() {
        return Some(n);
    }
    if let Some(id) = parse_gid_id(trimmed) {
        return Some(id);
    }
    let decoded = base64::Engine::decode(
        &base64::engine::general_purpose::URL_SAFE_NO_PAD,
        trimmed.as_bytes(),
    )
    .or_else(|_| {
        base64::Engine::decode(
            &base64::engine::general_purpose::URL_SAFE,
            trimmed.as_bytes(),
        )
    })
    .or_else(|_| {
        base64::Engine::decode(
            &base64::engine::general_purpose::STANDARD,
            trimmed.as_bytes(),
        )
    })
    .ok()?;
    let text = std::str::from_utf8(&decoded).ok()?;
    parse_gid_id(text)
}

fn parse_stream_room_id(stream: &str) -> Option<i64> {
    if let Some(id) = parse_stream_segment_id(stream) {
        return Some(id);
    }
    for seg in stream.rsplit(':') {
        if let Some(id) = parse_stream_segment_id(seg) {
            return Some(id);
        }
    }
    None
}

fn cable_json_field(val: &serde_json::Value, key: &str) -> String {
    match val.get(key) {
        Some(serde_json::Value::String(s)) => s.clone(),
        Some(serde_json::Value::Null) | None => String::new(),
        Some(other) => other.to_string(),
    }
}

async fn send_unauthorized_and_close(mut socket: axum::extract::ws::WebSocket) {
    use axum::extract::ws::Message;
    let _ = socket
        .send(Message::Text(
            "{\"type\":\"disconnect\",\"reason\":\"unauthorized\",\"reconnect\":false}"
                .to_string()
                .into(),
        ))
        .await;
    let _ = socket.send(Message::Close(None)).await;
}

async fn run_cable_session(
    socket: axum::extract::ws::WebSocket,
    user: CableUser,
    identity: CableIdentity,
    db: CableDb,
) {
    use axum::extract::ws::Message;
    use futures_util::{SinkExt as _, StreamExt as _};

    let (mut ws_tx, mut ws_rx) = socket.split();
    if ws_tx
        .send(Message::Text("{\"type\":\"welcome\"}".to_string().into()))
        .await
        .is_err()
    {
        return;
    }

    let (out_tx, mut out_rx) = tokio::sync::mpsc::channel::<CableOut>(256);
    let conn_id = hub_register_conn(user.key.clone(), out_tx.clone());
    let conn = CableConn { id: conn_id, user, identity, tx: out_tx };
    let mut subs: std::collections::BTreeMap<String, CableSub> = std::collections::BTreeMap::new();
    let mut ping_interval = tokio::time::interval(std::time::Duration::from_secs(3));
    ping_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    ping_interval.tick().await;

    loop {
        tokio::select! {
            biased;
            maybe_out = out_rx.recv() => {
                match maybe_out {
                    Some(CableOut::Frame(frame)) => {
                        if ws_tx.send(Message::Text(frame.into())).await.is_err() {
                            break;
                        }
                    }
                    Some(CableOut::Disconnect { reason, reconnect }) => {
                        let msg = format!(
                            "{{\"type\":\"disconnect\",\"reason\":\"{reason}\",\"reconnect\":{reconnect}}}"
                        );
                        let _ = ws_tx.send(Message::Text(msg.into())).await;
                        let _ = ws_tx.send(Message::Close(None)).await;
                        break;
                    }
                    None => break,
                }
            }
            _ = ping_interval.tick() => {
                let ping = format!("{{\"type\":\"ping\",\"message\":{}}}", unix_secs());
                if ws_tx.send(Message::Text(ping.into())).await.is_err() {
                    break;
                }
            }
            maybe_in = ws_rx.next() => {
                match maybe_in {
                    Some(Ok(Message::Text(text))) => {
                        let Ok(cmd) = serde_json::from_str::<serde_json::Value>(text.as_str()) else {
                            continue;
                        };
                        let command = cmd.get("command").and_then(|v| v.as_str()).unwrap_or("");
                        let identifier = cmd.get("identifier").and_then(|v| v.as_str()).unwrap_or("");
                        if identifier.is_empty() {
                            continue;
                        }
                        match command {
                            "subscribe" => {
                                if subs.contains_key(identifier) {
                                    continue;
                                }
                                let id_val = serde_json::from_str::<serde_json::Value>(identifier)
                                    .unwrap_or(serde_json::Value::Null);
                                if let Some(sub) = cable_admit(&conn, &db, identifier, &id_val).await {
                                    hub_subscribe(conn.id, &sub.identifier, &sub.streams);
                                    let confirm = format!(
                                        "{{\"identifier\":{},\"type\":\"confirm_subscription\"}}",
                                        serde_json::to_string(&sub.identifier).unwrap_or_else(|_| "\"\"".to_string())
                                    );
                                    if ws_tx.send(Message::Text(confirm.into())).await.is_err() {
                                        subs.insert(sub.identifier.clone(), sub);
                                        break;
                                    }
                                    cable_after_subscribe(&conn, &db, &sub).await;
                                    subs.insert(sub.identifier.clone(), sub);
                                } else {
                                    let reject = format!(
                                        "{{\"identifier\":{},\"type\":\"reject_subscription\"}}",
                                        serde_json::to_string(identifier).unwrap_or_else(|_| "\"\"".to_string())
                                    );
                                    if ws_tx.send(Message::Text(reject.into())).await.is_err() {
                                        break;
                                    }
                                }
                            }
                            "unsubscribe" => {
                                if let Some(sub) = subs.remove(identifier) {
                                    hub_unsubscribe(conn.id, &sub.identifier, &sub.streams);
                                    cable_on_unsubscribe(&conn, &db, &sub).await;
                                }
                            }
                            "message" => {
                                if let Some(sub) = subs.get(identifier) {
                                    let data_raw = cmd.get("data").and_then(|v| v.as_str()).unwrap_or("{}");
                                    let data_val = serde_json::from_str::<serde_json::Value>(data_raw)
                                        .unwrap_or(serde_json::Value::Null);
                                    if let Some(action) = data_val.get("action").and_then(|v| v.as_str()) {
                                        cable_perform(&conn, &db, sub, action, &data_val).await;
                                    }
                                }
                            }
                            _ => {}
                        }
                    }
                    Some(Ok(Message::Ping(payload))) => {
                        if ws_tx.send(Message::Pong(payload)).await.is_err() {
                            break;
                        }
                    }
                    Some(Ok(Message::Close(_))) | Some(Err(_)) | None => break,
                    Some(Ok(_)) => {}
                }
            }
        }
    }

    hub_remove_conn(conn.id);
    for (_id, sub) in subs {
        cable_on_unsubscribe(&conn, &db, &sub).await;
    }
}
"##;
