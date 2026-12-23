use r2r_rmcp::{compile, emit_files};
use r2r_rmcp::emit::client_rs;
use r2r_rmcp::lockfile::pin_for_rmcp;
use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::Duration;

const GZIP_SRV: &str = r##"
mcp "gzip_mcp_srv", version: "0.1.0" do
  rust_crate "tokio-stream", "0.1"
  setting :http_port, env: "GZIP_SRV_PORT", type: :i64, default: 48241

  rust_item <<~RUST
    mod sse_mod {
        pub async fn events() -> axum::response::Response {
            let (tx, rx) = tokio::sync::mpsc::unbounded_channel::<Result<String, std::convert::Infallible>>();
            let _ = tx.send(Ok("data: ready\n\n".to_string()));
            tokio::spawn(async move {
                let _keep_alive = tx;
                tokio::time::sleep(std::time::Duration::from_secs(60)).await;
            });
            let stream = tokio_stream::wrappers::UnboundedReceiverStream::new(rx);
            axum::response::Response::builder()
                .status(axum::http::StatusCode::OK)
                .header(axum::http::header::CONTENT_TYPE, "text/event-stream")
                .body(axum::body::Body::from_stream(stream))
                .unwrap()
        }
    }
  RUST

  transport :http, port: setting(:http_port), bind: "127.0.0.1", path: "/mcp",
            compression: :gzip, events_route: "/events", events_handler: "sse_mod::events"

  tool :big_payload, description: "Returns a >1KB repetitive payload", read_only: true do
    s = "r2r-gzip-compression-payload-"
    s = s + s
    s = s + s
    s = s + s
    s = s + s
    s = s + s
    s + s
  end
end
"##;

fn smoke_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("r2r_rmcp_gzip_{tag}_{}", std::process::id()));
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

fn free_port() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind free port");
    listener.local_addr().expect("free port addr").port()
}

struct ServerProcess(Child);

impl Drop for ServerProcess {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn wait_until_ready(addr: &str) {
    for _ in 0..200 {
        if TcpStream::connect(addr).is_ok() {
            return;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    panic!("server at {addr} did not become ready");
}

struct HttpResponse {
    status_line: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl HttpResponse {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

fn decode_chunked(mut raw: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    loop {
        let Some(pos) = raw.windows(2).position(|w| w == b"\r\n") else {
            break;
        };
        let size_str = std::str::from_utf8(&raw[..pos]).unwrap_or("0").trim();
        let size_hex = size_str.split(';').next().unwrap_or("0").trim();
        let size = usize::from_str_radix(size_hex, 16).unwrap_or(0);
        raw = &raw[pos + 2..];
        if size == 0 {
            break;
        }
        if raw.len() < size {
            out.extend_from_slice(raw);
            break;
        }
        out.extend_from_slice(&raw[..size]);
        raw = &raw[size..];
        if raw.starts_with(b"\r\n") {
            raw = &raw[2..];
        }
    }
    out
}

fn send_http(addr: &str, request: &str) -> HttpResponse {
    let mut stream = TcpStream::connect(addr).expect("connect to server");
    stream.set_read_timeout(Some(Duration::from_secs(5))).ok();
    stream.write_all(request.as_bytes()).expect("write request");
    stream.flush().ok();
    let mut raw = Vec::new();
    let _ = stream.read_to_end(&mut raw);
    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .unwrap_or_else(|| panic!("malformed HTTP response: {:?}", String::from_utf8_lossy(&raw)));
    let head = String::from_utf8_lossy(&raw[..split]).into_owned();
    let mut lines = head.lines();
    let status_line = lines.next().unwrap_or_default().to_string();
    let mut headers = Vec::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.push((k.trim().to_string(), v.trim().to_string()));
        }
    }
    let body_raw = &raw[split + 4..];
    let is_chunked = headers
        .iter()
        .any(|(k, v)| k.eq_ignore_ascii_case("transfer-encoding") && v.to_ascii_lowercase().contains("chunked"));
    let body = if is_chunked {
        decode_chunked(body_raw)
    } else {
        body_raw.to_vec()
    };
    HttpResponse { status_line, headers, body }
}

fn post_mcp(addr: &str, session: Option<&str>, accept_gzip: bool, json_body: &str) -> HttpResponse {
    let mut req = format!(
        "POST /mcp HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nAccept: application/json, text/event-stream\r\nContent-Length: {}\r\nConnection: close\r\n",
        json_body.len()
    );
    if let Some(sid) = session {
        req.push_str(&format!("Mcp-Session-Id: {sid}\r\n"));
    }
    if accept_gzip {
        req.push_str("Accept-Encoding: gzip\r\n");
    }
    req.push_str("\r\n");
    req.push_str(json_body);
    send_http(addr, &req)
}

fn gunzip(bytes: &[u8]) -> Vec<u8> {
    assert!(bytes.len() >= 2 && bytes[0] == 0x1f && bytes[1] == 0x8b, "missing gzip magic bytes");
    let mut child = Command::new("gzip")
        .arg("-dc")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn gzip -dc");
    child.stdin.as_mut().unwrap().write_all(bytes).expect("write gzip stdin");
    let out = child.wait_with_output().expect("wait gzip -dc");
    assert!(
        out.status.success(),
        "gzip -dc failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    out.stdout
}

#[test]
fn compression_reader_accepts_gzip_and_none_and_rejects_invalid() {
    let ok_none = r##"
mcp "no_gzip_srv" do
  transport :http, port: 8080, compression: :none
  tool :ping, description: "Ping" do
    "pong"
  end
end
"##;
    let ir_none = compile("no_gzip.rbst", ok_none).expect("compression: :none compiles");
    assert!(!ir_none.http_compression());
    let files_none = emit_files(&ir_none);
    assert!(!files_none["Cargo.toml"].contains("flate2"));
    assert!(!files_none["src/main.rs"].contains("apply_gzip_front"));

    let bad_brotli = r##"
mcp "bad_brotli_srv" do
  transport :http, port: 8080, compression: :brotli
  tool :ping, description: "Ping" do
    "pong"
  end
end
"##;
    let err = compile("bad_brotli.rbst", bad_brotli).expect_err("compression: :brotli must fail");
    let msg = &err.diagnostics[0].message;
    assert!(msg.contains(":gzip") && msg.contains(":none"), "unexpected error: {msg}");

    let bad_stdio = r##"
mcp "bad_stdio_srv" do
  transport :stdio, compression: :gzip
  tool :ping, description: "Ping" do
    "pong"
  end
end
"##;
    let err_stdio = compile("bad_stdio.rbst", bad_stdio).expect_err("stdio compression must fail");
    assert!(err_stdio.diagnostics[0].message.contains("only valid"));
}

#[test]
fn http_gzip_compresses_json_rpc_and_streams_sse_without_stalling() {
    let ir = compile("gzip_mcp_srv.rbst", GZIP_SRV).expect("gzip server compiles");
    assert!(ir.http_compression());
    let files = emit_files(&ir);
    assert!(files["Cargo.toml"].contains(
        r#"flate2 = { version = "1.1", features = ["zlib-rs", "runtime_detection"] }"#
    ));
    assert!(files["src/main.rs"].contains("async fn apply_gzip_front("));
    assert!(files["src/main.rs"].contains(".layer(axum::middleware::from_fn(apply_gzip_front))"));
    assert!(files.contains_key("Cargo.lock"), "vetted lock must cover flate2 + tokio-stream");

    let dir = smoke_dir("server");
    write_emitted(&dir, &files);
    let target = smoke_target_dir();
    let build = run_cargo_locked(&["build"], &dir.join("Cargo.toml"), &target);
    assert!(
        build.status.success(),
        "emitted gzip server build failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&build.stdout),
        String::from_utf8_lossy(&build.stderr)
    );

    let bin = target.join("debug").join("gzip_mcp_srv");
    let port = free_port();
    let child = Command::new(&bin)
        .env("GZIP_SRV_PORT", port.to_string())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn gzip server");
    let _guard = ServerProcess(child);
    let addr = format!("127.0.0.1:{port}");
    wait_until_ready(&addr);

    // 1. Initialize MCP session
    let init_req = r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"gzip-test","version":"0.1.0"}}}"#;
    let init_res = post_mcp(&addr, None, false, init_req);
    assert!(
        init_res.status_line.starts_with("HTTP/1.1 200"),
        "initialize failed: {} ct={:?} body={}",
        init_res.status_line,
        init_res.header("content-type"),
        String::from_utf8_lossy(&init_res.body)
    );
    let session_id = init_res.header("mcp-session-id").map(str::to_string);
    let init_json: serde_json::Value = serde_json::from_slice(&init_res.body)
        .expect("initialize response must be valid JSON-RPC");
    assert_eq!(init_json["id"], 1);

    let notif = r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#;
    let notif_res = post_mcp(&addr, session_id.as_deref(), false, notif);
    assert!(
        notif_res.status_line.starts_with("HTTP/1.1 202") || notif_res.status_line.starts_with("HTTP/1.1 200"),
        "initialized notification failed: {}",
        notif_res.status_line
    );

    // 2. Call big_payload WITH Accept-Encoding: gzip
    let expected = "r2r-gzip-compression-payload-".repeat(64);
    let call_req = r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"big_payload","arguments":{}}}"#;
    let gz_res = post_mcp(&addr, session_id.as_deref(), true, call_req);
    assert!(
        gz_res.status_line.starts_with("HTTP/1.1 200"),
        "gzip tool call failed: {} ct={:?}",
        gz_res.status_line,
        gz_res.header("content-type")
    );
    assert_eq!(
        gz_res.header("content-encoding").map(|s| s.to_ascii_lowercase()).as_deref(),
        Some("gzip"),
        "expected Content-Encoding: gzip; headers={:?}",
        gz_res.headers
    );
    let vary = gz_res.header("vary").unwrap_or_default().to_ascii_lowercase();
    assert!(vary.contains("accept-encoding"), "expected Vary: accept-encoding; got {vary:?}");
    let decompressed = String::from_utf8(gunzip(&gz_res.body)).expect("utf8 gunzip");
    assert!(decompressed.contains(&expected), "gunzipped payload missing expected body");
    assert!(
        gz_res.body.len() < decompressed.len() / 2,
        "gzip should compress repetitive >1KB payload significantly ({} vs {})",
        gz_res.body.len(),
        decompressed.len()
    );

    // 3. Call big_payload WITHOUT Accept-Encoding: gzip
    let plain_res = post_mcp(&addr, session_id.as_deref(), false, call_req);
    assert!(plain_res.status_line.starts_with("HTTP/1.1 200"));
    assert!(plain_res.header("content-encoding").is_none(), "plain response must not be gzipped");
    let plain_body = String::from_utf8(plain_res.body).expect("utf8 plain");
    assert!(plain_body.contains(&expected), "plain payload missing expected body");

    // 4. Connect to infinite SSE GET /events WITH Accept-Encoding: gzip -> must stream immediately!
    let mut sse_stream = TcpStream::connect(&addr).expect("connect /events");
    sse_stream.set_read_timeout(Some(Duration::from_secs(3))).ok();
    sse_stream
        .write_all(b"GET /events HTTP/1.1\r\nHost: localhost\r\nAccept-Encoding: gzip\r\n\r\n")
        .expect("write GET /events");
    sse_stream.flush().ok();

    let mut acc = Vec::new();
    let mut buf = [0u8; 512];
    while !String::from_utf8_lossy(&acc).contains("data: ready") {
        let n = sse_stream
            .read(&mut buf)
            .expect("SSE response must stream immediately without hanging");
        assert!(n > 0, "SSE stream closed before first event: {:?}", String::from_utf8_lossy(&acc));
        acc.extend_from_slice(&buf[..n]);
    }
    let sse_text = String::from_utf8_lossy(&acc);
    assert!(sse_text.starts_with("HTTP/1.1 200"), "SSE status: {sse_text}");
    let sse_lower = sse_text.to_ascii_lowercase();
    assert!(sse_lower.contains("content-type: text/event-stream"), "SSE headers: {sse_text}");
    assert!(!sse_lower.contains("content-encoding: gzip"), "SSE must NOT be gzipped: {sse_text}");
    assert!(sse_text.contains("data: ready"), "SSE first event missing: {sse_text}");
}


const GZIP_CLIENT_MOCK_TESTS: &str = r####"#[cfg(test)]
mod gzip_client_oracle {
    use super::{big_payload, decode_gzip_bounded, ADDR_VAR};
    use rmcp::transport::streamable_http_client::StreamableHttpError;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::Arc;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};

    const TEXT: &str = "r2r-gzip-compression-payload-";

    fn gzip_bytes(data: &[u8]) -> Vec<u8> {
        use std::io::Write as _;
        let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        encoder.write_all(data).expect("gzip write");
        encoder.finish().expect("gzip finish")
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
            return Some((
                head,
                String::from_utf8_lossy(&buffer[start..start + length]).into_owned(),
            ));
        }
    }

    async fn respond(stream: &mut TcpStream, status: u16, extra: &str, body: &[u8]) {
        let head = format!(
            "HTTP/1.1 {status} OK\r\n{extra}content-length: {}\r\nconnection: close\r\n\r\n",
            body.len()
        );
        let _ = stream.write_all(head.as_bytes()).await;
        let _ = stream.write_all(body).await;
        let _ = stream.flush().await;
        let _ = stream.shutdown().await;
    }

    async fn handle(mut stream: TcpStream, calls: Arc<AtomicUsize>, saw_gzip: Arc<AtomicBool>) {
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
            respond(&mut stream, 200, "", b"").await;
            return;
        }
        if method == "GET" {
            respond(&mut stream, 405, "", b"").await;
            return;
        }
        if head.to_ascii_lowercase().contains("accept-encoding: gzip") {
            saw_gzip.store(true, Ordering::SeqCst);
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
                let payload = serde_json::json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": {
                        "protocolVersion": "2025-03-26",
                        "capabilities": {},
                        "serverInfo": { "name": "mock-gzip", "version": "0.1.0" }
                    }
                });
                let rendered = payload.to_string();
                respond(
                    &mut stream,
                    200,
                    "content-type: application/json\r\nmcp-session-id: session-1\r\n",
                    rendered.as_bytes(),
                )
                .await;
            }
            "notifications/initialized" => respond(&mut stream, 202, "", b"").await,
            "tools/call" => {
                let index = calls.fetch_add(1, Ordering::SeqCst);
                let text = TEXT.repeat(64);
                let payload = serde_json::json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": { "content": [{ "type": "text", "text": text }], "isError": false }
                })
                .to_string();
                if index == 0 {
                    let gz = gzip_bytes(payload.as_bytes());
                    respond(
                        &mut stream,
                        200,
                        "content-type: application/json\r\ncontent-encoding: gzip\r\n",
                        &gz,
                    )
                    .await;
                } else if index == 1 {
                    respond(
                        &mut stream,
                        200,
                        "content-type: application/json\r\n",
                        payload.as_bytes(),
                    )
                    .await;
                } else {
                    respond(
                        &mut stream,
                        200,
                        "content-type: application/json\r\ncontent-encoding: gzip\r\n",
                        b"this-is-not-gzip",
                    )
                    .await;
                }
            }
            _ => {
                respond(
                    &mut stream,
                    200,
                    "content-type: application/json\r\n",
                    b"{\"jsonrpc\":\"2.0\",\"id\":0,\"result\":{}}",
                )
                .await
            }
        }
    }

    #[tokio::test]
    async fn sends_accept_encoding_decodes_gzip_and_handles_plain_and_corrupt() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind mock");
        let addr = listener.local_addr().expect("mock addr").to_string();
        std::env::set_var(ADDR_VAR, &addr);
        let calls = Arc::new(AtomicUsize::new(0));
        let saw_gzip = Arc::new(AtomicBool::new(false));
        let accepting_calls = calls.clone();
        let accepting_gzip = saw_gzip.clone();
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                tokio::spawn(handle(stream, accepting_calls.clone(), accepting_gzip.clone()));
            }
        });

        let gz = big_payload().await.expect("gzip response must decode");
        assert!(
            gz.len() > 1024,
            "decoded gzip payload should exceed 1KB, got {}",
            gz.len()
        );
        assert!(gz.contains(TEXT), "decoded gzip payload mismatch");
        assert!(
            saw_gzip.load(Ordering::SeqCst),
            "client must send Accept-Encoding: gzip on POST"
        );

        let plain = big_payload().await.expect("plain response must decode");
        assert!(plain.contains(TEXT), "plain payload mismatch");

        let corrupt = big_payload().await.expect_err("corrupt gzip must return an error");
        assert!(
            corrupt.to_ascii_lowercase().contains("gzip"),
            "corrupt gzip error should mention gzip, got: {corrupt}"
        );
    }

    #[test]
    fn bounded_decode_rejects_corrupt_and_oversized() {
        let corrupt =
            decode_gzip_bounded(b"definitely-not-gzip", 1024).expect_err("corrupt must fail");
        assert!(matches!(corrupt, StreamableHttpError::UnexpectedServerResponse(_)));
        let expanded = vec![b'a'; 4096];
        let compressed = gzip_bytes(&expanded);
        let oversized = decode_gzip_bounded(&compressed, 1024).expect_err("oversized must fail");
        assert!(matches!(
            oversized,
            StreamableHttpError::ResponseBodyTooLarge { max_size: 1024 }
        ));
    }
}"####;

const GZIP_CLIENT_LIVE_TESTS: &str = r####"#[cfg(test)]
mod live_gzip_client {
    use super::big_payload;

    #[tokio::test]
    async fn calls_big_payload_over_live_gzip_server() {
        let payload = big_payload().await.expect("live gzip call must succeed");
        assert!(payload.len() > 1024, "live payload too small: {}", payload.len());
        assert!(
            payload.contains("r2r-gzip-compression-payload-"),
            "live payload mismatch"
        );
    }
}"####;

fn run_generated_client_tests(
    tag: &str,
    pkg: &str,
    artifact: &r2r_rmcp::emit::ClientArtifact,
    extra_tests: &str,
    envs: &[(&str, String)],
) -> String {
    let mut lib = artifact.source.clone();
    lib.push_str(extra_tests);

    let mut deps = String::new();
    for (name, spec) in &artifact.deps {
        deps.push_str(&format!("{name} = {spec}\n"));
    }
    let mut files = BTreeMap::new();
    files.insert(
        "Cargo.toml".to_string(),
        format!(
            "[package]\nname = \"{pkg}\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\n{deps}\n[lib]\npath = \"src/lib.rs\"\n"
        ),
    );
    let dep_names: Vec<&str> = artifact.deps.keys().map(String::as_str).collect();
    let lock = pin_for_rmcp(pkg, "0.1.0", &dep_names, true, false)
        .expect("client deps are covered by the vetted lock");
    files.insert("Cargo.lock".to_string(), lock);
    files.insert("src/lib.rs".to_string(), lib);

    let dir = smoke_dir(tag);
    write_emitted(&dir, &files);
    let target = smoke_target_dir();

    let generate = |offline: bool| {
        let mut cmd = Command::new("cargo");
        cmd.arg("generate-lockfile");
        if offline {
            cmd.arg("--offline");
        }
        cmd.arg("--manifest-path")
            .arg(dir.join("Cargo.toml"))
            .env("CARGO_TARGET_DIR", &target)
            .output()
            .expect("cargo generate-lockfile should run")
    };
    let gen = generate(true);
    let gen_ok = gen.status.success();
    let gen = if gen_ok {
        gen
    } else {
        let err = String::from_utf8_lossy(&gen.stderr);
        let offline_hint = err.contains("--offline")
            || err.contains("no matching package named")
            || err.contains("attempting to make an HTTP request");
        if offline_hint {
            generate(false)
        } else {
            gen
        }
    };
    assert!(
        gen.status.success(),
        "generated client {pkg} lock generation failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&gen.stdout),
        String::from_utf8_lossy(&gen.stderr)
    );

    let run = |offline: bool| {
        let mut cmd = Command::new("cargo");
        cmd.args(["test", "--locked"]);
        if offline {
            cmd.arg("--offline");
        }
        cmd.arg("--manifest-path")
            .arg(dir.join("Cargo.toml"))
            .env("CARGO_TARGET_DIR", &target)
            .env("RUSTFLAGS", "-Dwarnings");
        for (name, value) in envs {
            cmd.env(name, value);
        }
        cmd.output().expect("cargo test should run")
    };
    let out = run(true);
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr);
        if err.contains("--offline")
            || err.contains("no matching package named")
            || err.contains("attempting to make an HTTP request")
        {
            let retry = run(false);
            assert!(
                retry.status.success(),
                "generated client {pkg} tests failed:\nstdout:\n{}\nstderr:\n{}",
                String::from_utf8_lossy(&retry.stdout),
                String::from_utf8_lossy(&retry.stderr)
            );
            return String::from_utf8_lossy(&retry.stdout).into_owned();
        }
    }
    assert!(
        out.status.success(),
        "generated client {pkg} tests failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).into_owned()
}
#[test]
fn generated_client_gzip_oracle_sends_accept_encoding_and_decodes() {
    let ir = compile("gzip_mcp_srv.rbst", GZIP_SRV).expect("gzip server compiles");
    let artifact = client_rs(&ir, "gzip_mcp", "gzip_mcp_srv").expect("client generation");
    let stdout = run_generated_client_tests(
        "client_oracle",
        "gzip_client_oracle",
        &artifact,
        GZIP_CLIENT_MOCK_TESTS,
        &[],
    );
    assert!(
        stdout.contains("sends_accept_encoding_decodes_gzip_and_handles_plain_and_corrupt"),
        "missing oracle test result:\n{stdout}"
    );
    assert!(
        stdout.contains("bounded_decode_rejects_corrupt_and_oversized"),
        "missing bounded decode test result:\n{stdout}"
    );
}

#[test]
fn generated_client_interops_with_live_gzip_server() {
    let ir = compile("gzip_mcp_srv.rbst", GZIP_SRV).expect("gzip server compiles");
    let files = emit_files(&ir);
    let dir = smoke_dir("server_live");
    write_emitted(&dir, &files);
    let target = smoke_target_dir();
    let build = run_cargo_locked(&["build"], &dir.join("Cargo.toml"), &target);
    assert!(
        build.status.success(),
        "live gzip server build failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&build.stdout),
        String::from_utf8_lossy(&build.stderr)
    );
    let bin = target.join("debug").join("gzip_mcp_srv");
    assert!(bin.exists(), "missing server binary at {bin:?}");
    let port = free_port();
    let child = Command::new(&bin)
        .env("GZIP_SRV_PORT", port.to_string())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn live gzip server");
    let _guard = ServerProcess(child);
    let addr = format!("127.0.0.1:{port}");
    wait_until_ready(&addr);

    let artifact = client_rs(&ir, "gzip_mcp", "gzip_mcp_srv").expect("client generation");
    let stdout = run_generated_client_tests(
        "client_live",
        "gzip_client_live",
        &artifact,
        GZIP_CLIENT_LIVE_TESTS,
        &[("GZIP_MCP_ADDR", addr)],
    );
    assert!(
        stdout.contains("calls_big_payload_over_live_gzip_server"),
        "missing live test result:\n{stdout}"
    );
}
