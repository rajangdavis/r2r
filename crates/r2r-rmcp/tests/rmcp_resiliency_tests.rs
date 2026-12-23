use r2r_rmcp::emit::{client_rs, client_rs_for_contract};
use r2r_rmcp::lockfile::pin_for_rmcp;
use r2r_rmcp::{compile, emit_files};
use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::Duration;

const EVENTS_SRV: &str = r##"
mcp "events_auth_srv", version: "0.1.0" do
  setting :http_port, env: "EVENTS_AUTH_PORT", type: :i64, default: 48231
  setting :token, env: "EVENTS_AUTH_TOKEN", secret: true

  rust_item "mod sse_mod { pub async fn events() -> impl axum::response::IntoResponse { ([(axum::http::header::CONTENT_TYPE, \"text/event-stream\")], \"data: ready\") } }"

  transport :http, port: setting(:http_port), bind: "127.0.0.1", path: "/mcp",
            auth_setting: :token, events_route: "/events", events_handler: "sse_mod::events"

  tool :read_probe, description: "Read probe", read_only: true do
    "read-ok"
  end

  tool :write_probe, description: "Write probe" do
    "write-ok"
  end
end
"##;

const CLIENT_TESTS: &str = r###"
#[cfg(test)]
mod resiliency_tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};

    #[derive(Clone, Copy, PartialEq)]
    enum Mode {
        Ok,
        ExpireOnce,
        DropOnce,
    }

    struct Mock {
        init_count: AtomicUsize,
        tool_calls: AtomicUsize,
        mode: std::sync::Mutex<Mode>,
    }

    impl Mock {
        fn set_mode(&self, mode: Mode) {
            *self.mode.lock().unwrap() = mode;
        }
    }

    fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
        haystack.windows(needle.len()).position(|window| window == needle)
    }

    async fn read_request(stream: &mut TcpStream) -> Option<(String, String)> {
        let mut buffer = Vec::new();
        let mut chunk = [0u8; 1024];
        loop {
            let read = stream.read(&mut chunk).await.ok()?;
            if read == 0 {
                return None;
            }
            buffer.extend_from_slice(&chunk[..read]);
            let Some(split) = find(&buffer, b"\r\n\r\n") else {
                continue;
            };
            let head = String::from_utf8_lossy(&buffer[..split]).into_owned();
            let length = head
                .lines()
                .find_map(|line| {
                    let (name, value) = line.split_once(':')?;
                    if name.eq_ignore_ascii_case("content-length") {
                        value.trim().parse::<usize>().ok()
                    } else {
                        None
                    }
                })
                .unwrap_or(0);
            let start = split + 4;
            while buffer.len() < start + length {
                let read = stream.read(&mut chunk).await.ok()?;
                if read == 0 {
                    return None;
                }
                buffer.extend_from_slice(&chunk[..read]);
            }
            return Some((head, String::from_utf8_lossy(&buffer[start..start + length]).into_owned()));
        }
    }

    async fn respond(stream: &mut TcpStream, status: u16, extra: &str, body: &str) {
        let head = format!(
            "HTTP/1.1 {status} OK\r\ncontent-type: application/json\r\n{extra}content-length: {}\r\nconnection: close\r\n\r\n",
            body.len()
        );
        let _ = stream.write_all(head.as_bytes()).await;
        let _ = stream.write_all(body.as_bytes()).await;
        let _ = stream.flush().await;
        let _ = stream.shutdown().await;
    }

    async fn handle(mut stream: TcpStream, mock: Arc<Mock>) {
        let Some((head, body)) = read_request(&mut stream).await else {
            return;
        };
        let method = head
            .lines()
            .next()
            .unwrap_or_default()
            .split(' ')
            .next()
            .unwrap_or_default()
            .to_string();
        if method == "DELETE" {
            respond(&mut stream, 200, "", "").await;
            return;
        }
        if method == "GET" {
            respond(&mut stream, 405, "", "").await;
            return;
        }
        let message: serde_json::Value =
            serde_json::from_str(&body).unwrap_or(serde_json::Value::Null);
        let rpc = message
            .get("method")
            .and_then(|value| value.as_str())
            .unwrap_or_default();
        let id = message.get("id").cloned().unwrap_or(serde_json::Value::from(0));
        match rpc {
            "initialize" => {
                let count = mock.init_count.fetch_add(1, Ordering::SeqCst) + 1;
                let payload = serde_json::json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": {
                        "protocolVersion": "2025-03-26",
                        "capabilities": {},
                        "serverInfo": { "name": "mock-mcp", "version": "0.1.0" }
                    }
                });
                let session = format!("mcp-session-id: session-{count}\r\n");
                respond(&mut stream, 200, &session, &payload.to_string()).await;
            }
            "notifications/initialized" => respond(&mut stream, 202, "", "").await,
            "tools/call" => {
                let mode = *mock.mode.lock().unwrap();
                if mode == Mode::DropOnce {
                    mock.set_mode(Mode::Ok);
                    let _ = stream.shutdown().await;
                    return;
                }
                if mode == Mode::ExpireOnce {
                    mock.set_mode(Mode::Ok);
                    respond(&mut stream, 404, "", "session expired").await;
                    return;
                }
                mock.tool_calls.fetch_add(1, Ordering::SeqCst);
                let tool = message["params"]["name"]
                    .as_str()
                    .unwrap_or("unknown")
                    .to_string();
                let payload = serde_json::json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": {
                        "content": [{ "type": "text", "text": format!("ok:{tool}") }],
                        "isError": false
                    }
                });
                respond(&mut stream, 200, "", &payload.to_string()).await;
            }
            _ => respond(&mut stream, 200, "", "{\"jsonrpc\":\"2.0\",\"id\":0,\"result\":{}}").await,
        }
    }

    #[tokio::test]
    async fn resident_session_reuses_and_recovers() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind mock");
        let addr = listener.local_addr().expect("mock addr").to_string();
        let mock = Arc::new(Mock {
            init_count: AtomicUsize::new(0),
            tool_calls: AtomicUsize::new(0),
            mode: std::sync::Mutex::new(Mode::Ok),
        });
        let accepting = mock.clone();
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                tokio::spawn(handle(stream, accepting.clone()));
            }
        });
        std::env::set_var(ADDR_VAR, &addr);
        std::env::set_var(AUTH_VAR, "test-token");

        assert_eq!(read_probe().await.expect("first read"), "ok:read_probe");
        assert_eq!(read_probe().await.expect("second read"), "ok:read_probe");
        assert_eq!(mock.init_count.load(Ordering::SeqCst), 1, "two calls must share one session");
        assert_eq!(mock.tool_calls.load(Ordering::SeqCst), 2);

        mock.set_mode(Mode::ExpireOnce);
        assert_eq!(read_probe().await.expect("read recovers from 404"), "ok:read_probe");
        assert_eq!(mock.init_count.load(Ordering::SeqCst), 2, "404 must force a fresh handshake");

        mock.set_mode(Mode::ExpireOnce);
        assert_eq!(write_probe().await.expect("write recovers from 404"), "ok:write_probe");
        assert_eq!(mock.init_count.load(Ordering::SeqCst), 3);

        mock.set_mode(Mode::DropOnce);
        assert_eq!(read_probe().await.expect("read recovers from EOF"), "ok:read_probe");
        assert_eq!(mock.init_count.load(Ordering::SeqCst), 4, "EOF must reconnect for read-only");

        mock.set_mode(Mode::DropOnce);
        assert!(write_probe().await.is_err(), "mutating EOF must surface an error");
        assert_eq!(read_probe().await.expect("session heals after dead write"), "ok:read_probe");
        assert_eq!(mock.init_count.load(Ordering::SeqCst), 5, "dead session must be invalidated");
    }
}
"###;

const SSE_CLIENT_TESTS: &str = r###"
#[cfg(test)]
mod sse_tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
        haystack.windows(needle.len()).position(|w| w == needle)
    }

    async fn read_head(stream: &mut tokio::net::TcpStream) -> String {
        let mut buf = Vec::new();
        let mut chunk = [0u8; 1024];
        loop {
            let n = stream.read(&mut chunk).await.unwrap_or(0);
            if n == 0 { break; }
            buf.extend_from_slice(&chunk[..n]);
            if find(&buf, b"\r\n\r\n").is_some() { break; }
        }
        String::from_utf8_lossy(&buf).into_owned()
    }

    async fn write_chunk(stream: &mut tokio::net::TcpStream, body: &str) {
        let frame = format!("{:x}\r\n{}\r\n", body.len(), body);
        let _ = stream.write_all(frame.as_bytes()).await;
        let _ = stream.flush().await;
    }

    #[test]
    fn contract_client_has_no_events_route() {
        assert_eq!(EVENTS_ROUTE, Some("/events"), "real client must carry /events");
        assert!(contract::EVENTS_ROUTE.is_none(), "contract client must not subscribe");
    }

    #[tokio::test]
    async fn subscribe_events_streams_reconnects_and_stops_on_404() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind sse");
        let addr = listener.local_addr().unwrap().to_string();
        let heads = Arc::new(Mutex::new(Vec::<String>::new()));
        let conns = Arc::new(AtomicUsize::new(0));
        let heads_srv = heads.clone();
        let conns_srv = conns.clone();
        tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else { break };
                let idx = conns_srv.fetch_add(1, Ordering::SeqCst);
                let heads = heads_srv.clone();
                tokio::spawn(async move {
                    let head = read_head(&mut stream).await;
                    heads.lock().unwrap().push(head);
                    if idx >= 2 {
                        let _ = stream.write_all(
                            b"HTTP/1.1 404 Not Found\r\ncontent-length: 0\r\nconnection: close\r\n\r\n",
                        ).await;
                        let _ = stream.shutdown().await;
                        return;
                    }
                    let _ = stream.write_all(
                        b"HTTP/1.1 200 OK\r\ncontent-type: text/event-stream\r\ncache-control: no-cache\r\ntransfer-encoding: chunked\r\nconnection: close\r\n\r\n",
                    ).await;
                    let id = idx + 1;
                    write_chunk(&mut stream, &format!("id: {id}\nevent: tick\ndata: payload-{id}\n\n")).await;
                    let _ = stream.write_all(b"0\r\n\r\n").await;
                    let _ = stream.flush().await;
                    if idx == 1 {
                        tokio::time::sleep(std::time::Duration::from_secs(30)).await;
                    }
                    let _ = stream.shutdown().await;
                });
            }
        });
        std::env::set_var(ADDR_VAR, &addr);
        std::env::set_var(AUTH_VAR, "sse-token");

        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        let handle = tokio::spawn(subscribe_events(tx));

        let mut saw_connected = false;
        let first = loop {
            let (source, kind, data) = rx.recv().await.expect("first frame");
            if kind == "sse.connected" { saw_connected = true; continue; }
            if kind == "tick" { break (source, data); }
            if kind == "sse.unsupported" { panic!("unexpected unsupported on first connect: {data}"); }
        };
        assert!(saw_connected, "must emit sse.connected");
        assert_eq!(first.0, PART_NAME);
        assert_eq!(first.1, "payload-1");

        let second = loop {
            let (_, kind, data) = rx.recv().await.expect("second frame");
            if kind == "tick" && data == "payload-2" { break data; }
            if kind == "sse.unsupported" { panic!("unexpected unsupported on reconnect: {data}"); }
        };
        assert_eq!(second, "payload-2");

        {
            let heads = heads.lock().unwrap();
            assert!(heads.len() >= 2, "expected at least two SSE connections, got {}", heads.len());
            let reconnect = heads[1].to_ascii_lowercase();
            assert!(reconnect.contains("?since=1"), "reconnect uri missing since: {}", heads[1]);
            assert!(reconnect.contains("last-event-id: 1"), "reconnect missing Last-Event-ID: {}", heads[1]);
            assert!(reconnect.contains("authorization: bearer sse-token"), "reconnect missing bearer: {}", heads[1]);
        }

        let (tx2, mut rx2) = tokio::sync::mpsc::unbounded_channel();
        let handle2 = tokio::spawn(subscribe_events(tx2));
        let mut unsupported = false;
        for _ in 0..40 {
            match tokio::time::timeout(std::time::Duration::from_secs(5), rx2.recv()).await {
                Ok(Some((_, kind, _))) if kind == "sse.unsupported" => { unsupported = true; break; }
                Ok(Some(_)) => continue,
                _ => break,
            }
        }
        assert!(unsupported, "404 must emit sse.unsupported and stop retrying");
        tokio::time::timeout(std::time::Duration::from_secs(5), handle2)
            .await
            .expect("subscriber must stop after sse.unsupported")
            .expect("subscriber task panicked");
        handle.abort();
    }
}
"###;

fn smoke_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("r2r_rmcp_resiliency_{tag}_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("create temp dir");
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
        if let Some(parent) = full.parent() {
            std::fs::create_dir_all(parent).expect("create parent dirs");
        }
        std::fs::write(full, content).expect("write emitted file");
    }
}

fn run_cargo_locked(args: &[&str], manifest: &PathBuf, target: &PathBuf) -> std::process::Output {
    let run = |offline: bool| {
        let mut cmd = Command::new("cargo");
        cmd.args(args).arg("--locked");
        if offline {
            cmd.arg("--offline");
        }
        cmd.arg("--manifest-path")
            .arg(manifest)
            .env("CARGO_TARGET_DIR", target)
            .env("RUSTFLAGS", "-Dwarnings")
            .output()
            .expect("cargo command should run")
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

fn run_cargo_generate_lockfile(manifest: &PathBuf, target: &PathBuf) -> (std::process::Output, bool) {
    let run = |offline: bool| {
        let mut cmd = Command::new("cargo");
        cmd.arg("generate-lockfile");
        if offline {
            cmd.arg("--offline");
        }
        cmd.arg("--manifest-path")
            .arg(manifest)
            .env("CARGO_TARGET_DIR", target)
            .output()
            .expect("cargo generate-lockfile should run")
    };
    let out = run(true);
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr);
        if err.contains("--offline")
            || err.contains("no matching package named")
            || err.contains("attempting to make an HTTP request")
            || err.contains("failed to select a version")
            || err.contains("cannot access the network")
        {
            return (run(false), false);
        }
    }
    (out, true)
}

fn free_port() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind free port");
    listener.local_addr().expect("free port addr").port()
}

fn raw_http(addr: &str, request: &str) -> String {
    let mut stream = TcpStream::connect(addr).expect("connect to server");
    stream.set_read_timeout(Some(Duration::from_secs(5))).ok();
    stream.write_all(request.as_bytes()).expect("write request");
    stream.flush().ok();
    let mut out = String::new();
    let _ = stream.read_to_string(&mut out);
    out
}

fn wait_until_ready(addr: &str) {
    for _ in 0..200 {
        if let Ok(mut stream) = TcpStream::connect(addr) {
            let request = "GET /mcp HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";
            stream.set_read_timeout(Some(Duration::from_secs(5))).ok();
            if stream.write_all(request.as_bytes()).is_ok() {
                let mut out = String::new();
                let _ = stream.read_to_string(&mut out);
                if out.starts_with("HTTP/1.1 401") {
                    return;
                }
            }
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    panic!("server at {addr} did not become ready");
}

struct ServerProcess(Child);

impl Drop for ServerProcess {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn require_events_error(source: &str) -> String {
    let err = compile("bad_events.rbst", source).expect_err("invalid events transport must fail");
    let code = err.diagnostics[0].code.clone().unwrap_or_default();
    assert_eq!(code, "E-RMCP-TRANSPORT-EVENTS", "diagnostics: {}", err);
    format!("{}", err.diagnostics[0].message)
}

#[test]
fn events_transport_kwargs_are_validated() {
    let missing_handler = r##"
mcp "srv_a" do
  transport :http, port: 8080, events_route: "/events"
  tool :ping, description: "Ping" do
    "pong"
  end
end
"##;
    assert!(require_events_error(missing_handler).contains("together"));

    let missing_route = r##"
mcp "srv_b" do
  transport :http, port: 8080, events_handler: "sse_mod::events"
  tool :ping, description: "Ping" do
    "pong"
  end
end
"##;
    assert!(require_events_error(missing_route).contains("together"));

    let bad_handler = r##"
mcp "srv_c" do
  transport :http, port: 8080, events_route: "/events", events_handler: "sse-mod::events"
  tool :ping, description: "Ping" do
    "pong"
  end
end
"##;
    assert!(require_events_error(bad_handler).contains("Rust path"));

    let duplicate_path = r##"
mcp "srv_d" do
  transport :http, port: 8080, path: "/mcp", events_route: "/mcp", events_handler: "sse_mod::events"
  tool :ping, description: "Ping" do
    "pong"
  end
end
"##;
    assert!(require_events_error(duplicate_path).contains("differ"));

    let stdio_route = r##"
mcp "srv_e" do
  transport :stdio, events_route: "/events", events_handler: "sse_mod::events"
  tool :ping, description: "Ping" do
    "pong"
  end
end
"##;
    assert!(require_events_error(stdio_route).contains("only valid"));

    let bad_prefix = r##"
mcp "srv_f" do
  transport :http, port: 8080, events_route: "events", events_handler: "sse_mod::events"
  tool :ping, description: "Ping" do
    "pong"
  end
end
"##;
    assert!(require_events_error(bad_prefix).contains("start with"));

    let query = r##"
mcp "srv_g" do
  transport :http, port: 8080, events_route: "/events?stream=1", events_handler: "sse_mod::events"
  tool :ping, description: "Ping" do
    "pong"
  end
end
"##;
    assert!(require_events_error(query).contains("query"));
}

#[test]
fn emitted_auth_gated_events_route_compiles_and_enforces_bearer() {
    let ir = compile("events_auth_srv.rbst", EVENTS_SRV).expect("events server compiles");
    let files = emit_files(&ir);
    let main_rs = &files["src/main.rs"];
    let route_at = main_rs.find(".route(\"/events\"").expect("events route emitted");
    let auth_at = main_rs
        .find(".layer(axum::middleware::from_fn(require_bearer))")
        .expect("bearer layer emitted");
    assert!(route_at < auth_at, "events route must be mounted before the auth layer");
    assert!(main_rs.contains("axum::routing::get(sse_mod::events)"));

    let dir = smoke_dir("server");
    write_emitted(&dir, &files);
    let target = smoke_target_dir();
    let build = run_cargo_locked(&["build"], &dir.join("Cargo.toml"), &target);
    assert!(
        build.status.success(),
        "emitted events server build failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&build.stdout),
        String::from_utf8_lossy(&build.stderr)
    );

    let bin = target.join("debug").join("events_auth_srv");
    assert!(bin.exists(), "missing server binary at {bin:?}");
    let port = free_port();
    let token = "resiliency-test-token";
    let child = Command::new(&bin)
        .env("EVENTS_AUTH_PORT", port.to_string())
        .env("EVENTS_AUTH_TOKEN", token)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn events server");
    let _guard = ServerProcess(child);
    let addr = format!("127.0.0.1:{port}");
    wait_until_ready(&addr);

    let unauth_events = raw_http(
        &addr,
        "GET /events HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    );
    assert!(unauth_events.starts_with("HTTP/1.1 401"), "unauthenticated /events: {unauth_events}");

    let auth_events = raw_http(
        &addr,
        &format!("GET /events HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {token}\r\nConnection: close\r\n\r\n"),
    );
    assert!(auth_events.starts_with("HTTP/1.1 200"), "authenticated /events: {auth_events}");
    assert!(
        auth_events.to_ascii_lowercase().contains("content-type: text/event-stream"),
        "authenticated /events content type: {auth_events}"
    );

    let unauth_mcp = raw_http(
        &addr,
        "GET /mcp HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    );
    assert!(unauth_mcp.starts_with("HTTP/1.1 401"), "unauthenticated /mcp: {unauth_mcp}");
}

#[test]
fn generated_client_keeps_session_and_recovers_across_outages() {
    let ir = compile("events_auth_srv.rbst", EVENTS_SRV).expect("events server compiles");
    let artifact = client_rs(&ir, "events_auth", "events_auth_srv").expect("client generation");
    let mut lib = artifact.source.clone();
    lib.push_str(CLIENT_TESTS);

    let mut files = BTreeMap::new();
    let mut deps = String::new();
    for (name, spec) in &artifact.deps {
        deps.push_str(&format!("{name} = {spec}\n"));
    }
    files.insert(
        "Cargo.toml".to_string(),
        format!(
            "[package]\nname = \"events_auth_client\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\n{deps}\n[lib]\npath = \"src/lib.rs\"\n"
        ),
    );
    let dep_names: Vec<&str> = artifact.deps.keys().map(String::as_str).collect();
    let lock = pin_for_rmcp("events_auth_client", "0.1.0", &dep_names, true, false)
        .expect("client deps are covered by the vetted lock");
    files.insert("Cargo.lock".to_string(), lock);
    files.insert("src/lib.rs".to_string(), lib);

    let dir = smoke_dir("client");
    write_emitted(&dir, &files);
    let target = smoke_target_dir();
    let (generate, _used_offline) = run_cargo_generate_lockfile(&dir.join("Cargo.toml"), &target);
    assert!(
        generate.status.success(),
        "lock generation failed:\n{}",
        String::from_utf8_lossy(&generate.stderr)
    );
    let resolved = std::fs::read_to_string(dir.join("Cargo.lock")).expect("resolved lock");
    let names = |text: &str| -> std::collections::BTreeSet<String> {
        text.split("[[package]]")
            .filter_map(|block| {
                let line = block.lines().find(|line| line.starts_with("name = \""))?;
                Some(line.trim_start_matches("name = \"").trim_end_matches('"').to_string())
            })
            .collect()
    };
    let vetted = names(&files["Cargo.lock"]);
    let resolved = names(&resolved);
    // The vetted lock is resolved for the server feature set: hyper's client-only
    // crates are absent and rmcp's server-only deps are extra. Newer crates.io
    // patch releases (cached earlier in the same CI run) may also drop legacy
    // transitive crates such as once_cell -> OnceLock.
    let missing: Vec<&String> = resolved.difference(&vetted).collect();
    assert_eq!(missing, vec!["try-lock", "want"], "vetted lock client delta drifted");
    let extra: Vec<&str> = vetted.difference(&resolved).map(String::as_str).collect();
    let required_server_only = [
        "async-trait",
        "chacha20",
        "httpdate",
        "rand",
        "rand_core",
        "tower-service",
    ];
    for dep in required_server_only {
        assert!(
            extra.contains(&dep),
            "expected server-only dep '{dep}' to remain absent from client lock; extra={extra:?}"
        );
    }
    let optional_transitive_drops = [
        "once_cell",
        "bitflags",
        "lock_api",
        "parking_lot",
        "parking_lot_core",
        "redox_syscall",
        "scopeguard",
    ];
    let unexpected_extra: Vec<&str> = extra
        .iter()
        .copied()
        .filter(|dep| {
            !required_server_only.contains(dep) && !optional_transitive_drops.contains(dep)
        })
        .collect();
    assert!(
        unexpected_extra.is_empty(),
        "vetted lock server-only delta drifted unexpectedly: {unexpected_extra:?} (all extra={extra:?})"
    );
    let out = run_cargo_locked(&["test"], &dir.join("Cargo.toml"), &target);
    assert!(
        out.status.success(),
        "generated client resiliency tests failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("resident_session_reuses_and_recovers"), "stdout: {stdout}");
}


#[test]
fn emitted_client_streams_sse_and_recovers_on_reconnect() {
    let ir = compile("events_auth_srv.rbst", EVENTS_SRV).expect("events server compiles");
    let artifact = client_rs(&ir, "events_auth", "events_auth_srv").expect("client generation");
    let contract = client_rs_for_contract("contract_part", "contract_bin", &[]);
    let mut lib = artifact.source.clone();
    lib.push_str("\npub mod contract {\n");
    lib.push_str(&contract.source);
    lib.push_str("\n}\n");
    lib.push_str(SSE_CLIENT_TESTS);

    let mut files = BTreeMap::new();
    let mut deps = String::new();
    for (name, spec) in &artifact.deps {
        deps.push_str(&format!("{name} = {spec}\n"));
    }
    files.insert(
        "Cargo.toml".to_string(),
        format!(
            "[package]\nname = \"events_sse_client\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\n{deps}\n[lib]\npath = \"src/lib.rs\"\n"
        ),
    );
    let dep_names: Vec<&str> = artifact.deps.keys().map(String::as_str).collect();
    let lock = pin_for_rmcp("events_sse_client", "0.1.0", &dep_names, true, false)
        .expect("client deps are covered by the vetted lock");
    files.insert("Cargo.lock".to_string(), lock);
    files.insert("src/lib.rs".to_string(), lib);

    let dir = smoke_dir("sse_client");
    write_emitted(&dir, &files);
    let target = smoke_target_dir();
    let (generate, _used_offline) = run_cargo_generate_lockfile(&dir.join("Cargo.toml"), &target);
    assert!(
        generate.status.success(),
        "lock generation failed:\n{}",
        String::from_utf8_lossy(&generate.stderr)
    );
    let out = run_cargo_locked(&["test"], &dir.join("Cargo.toml"), &target);
    assert!(
        out.status.success(),
        "generated SSE client tests failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("subscribe_events_streams_reconnects_and_stops_on_404"),
        "stdout: {stdout}"
    );
    assert!(stdout.contains("contract_client_has_no_events_route"), "stdout: {stdout}");
}
