use r2r_rmcp::emit::client_rs;
use r2r_rmcp::{compile, emit_files, emit_part_files};
use serde_json::Value;
use std::io::{BufRead, BufReader, Write};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};

static COUNTER: AtomicUsize = AtomicUsize::new(0);

fn temp_dir(tag: &str) -> PathBuf {
    let n = COUNTER.fetch_add(1, Ordering::SeqCst);
    let dir = std::env::temp_dir().join(format!(
        "r2r_rmcp_ev_{tag}_{}_{}",
        std::process::id(),
        n
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

fn smoke_target_dir() -> PathBuf {
    let dir = std::env::temp_dir().join("r2r_rmcp_emit_smoke_target");
    std::fs::create_dir_all(&dir).expect("create smoke target dir");
    dir
}

fn run_cargo_locked(
    prefix_args: &[&str],
    manifest: &std::path::Path,
    target_dir: &std::path::Path,
) -> std::process::Output {
    let run = |offline: bool| {
        let mut cmd = Command::new("cargo");
        cmd.args(prefix_args).arg("--locked");
        if offline {
            cmd.arg("--offline");
        }
        cmd.arg("--manifest-path")
            .arg(manifest)
            .env("CARGO_TARGET_DIR", target_dir)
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

fn send_rpc(
    stdin: &mut std::process::ChildStdin,
    reader: &mut BufReader<std::process::ChildStdout>,
    req: &Value,
) -> Value {
    let line = serde_json::to_string(req).expect("serialize req");
    writeln!(stdin, "{line}").expect("write rpc");
    stdin.flush().expect("flush rpc");
    let mut resp = String::new();
    loop {
        resp.clear();
        let n = reader.read_line(&mut resp).expect("read rpc");
        assert!(n > 0, "child closed stdout before response");
        let trimmed = resp.trim();
        if trimmed.is_empty() {
            continue;
        }
        let v: Value = serde_json::from_str(trimmed).expect("valid json-rpc response");
        if v.get("id").is_some() {
            return v;
        }
    }
}

fn tool_text(resp: &Value) -> (bool, String) {
    let result = resp.get("result").unwrap_or(resp);
    let is_err = result
        .get("isError")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let text = result
        .get("content")
        .and_then(Value::as_array)
        .and_then(|arr| arr.first())
        .and_then(|item| item.get("text"))
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    (is_err, text)
}

#[test]
fn event_stream_validation_rejects_invalid_decls_and_uses() {
    let cases: &[(&str, &str, &str)] = &[
        (
            "dup",
            r#"mcp "s" do
  transport :http, port: 8080
  event_stream "/events"
  event_stream "/other"
end"#,
            "E-DUP-EVENT-STREAM",
        ),
        (
            "stdio",
            r#"mcp "s" do
  transport :stdio
  event_stream "/events"
end"#,
            "E-EVENT-STREAM",
        ),
        (
            "no_slash",
            r#"mcp "s" do
  transport :http, port: 8080
  event_stream "events"
end"#,
            "E-EVENT-STREAM",
        ),
        (
            "query_char",
            r#"mcp "s" do
  transport :http, port: 8080
  event_stream "/events?since=1"
end"#,
            "E-EVENT-STREAM",
        ),
        (
            "zero_ring",
            r#"mcp "s" do
  transport :http, port: 8080
  event_stream "/events", ring: 0
end"#,
            "E-EVENT-STREAM",
        ),
        (
            "zero_keepalive",
            r#"mcp "s" do
  transport :http, port: 8080
  event_stream "/events", keepalive_secs: 0
end"#,
            "E-EVENT-STREAM",
        ),
        (
            "unknown_resync_policy_kw",
            r#"mcp "s" do
  transport :http, port: 8080
  event_stream "/events", resync_policy: "custom::fn"
end"#,
            "E-EVENT-STREAM",
        ),
        (
            "conflict_legacy",
            r#"mcp "s" do
  transport :http, port: 8080, events_route: "/ev", events_handler: "ev::h"
  event_stream "/events"
end"#,
            "E-EVENT-STREAM",
        ),
        (
            "collide_mcp_path",
            r#"mcp "s" do
  transport :http, port: 8080, path: "/mcp"
  event_stream "/mcp"
end"#,
            "E-EVENT-STREAM",
        ),
        (
            "emit_without_decl_core",
            r#"mcp "s" do
  transport :http, port: 8080
  tool :t, description: "d" do
    emit_event("ping", "{}").to_s
  end
end"#,
            "E-BODY",
        ),
        (
            "latest_without_decl_core",
            r#"mcp "s" do
  transport :http, port: 8080
  tool :t, description: "d" do
    latest_event_seq().to_s
  end
end"#,
            "E-BODY",
        ),
        (
            "emit_without_decl_mcp_lowerer",
            r#"mcp "s" do
  setting :k, type: :string, default: "v"
  transport :http, port: 8080
  tool :t, description: "d" do
    _ = setting(:k)
    emit_event("ping", "{}").to_s
  end
end"#,
            "E-EVENT-STREAM",
        ),
        (
            "latest_without_decl_mcp_lowerer",
            r#"mcp "s" do
  setting :k, type: :string, default: "v"
  transport :http, port: 8080
  tool :t, description: "d" do
    _ = setting(:k)
    latest_event_seq().to_s
  end
end"#,
            "E-EVENT-STREAM",
        ),
    ];

    for (label, src, code) in cases {
        let err = compile(&format!("{label}.rbst"), src)
            .expect_err(&format!("expected failure for {label}"));
        assert_eq!(
            err.diagnostics[0].code.as_deref(),
            Some(*code),
            "wrong error code for {label}: {err}"
        );
    }
}

#[test]
fn event_stream_emits_compiles_and_passes_generated_unit_tests() {
    let src = r##"mcp "ev_srv", version: "0.1.0" do
  set :rust, :none
  setting :mcp_token, env: "EV_MCP_TOKEN", type: :string, default: "secret"
  transport :http, port: 8899, auth_setting: :mcp_token
  event_stream "/events", ring: 64, keepalive_secs: 15

  params :NoteIn do
    field :msg, :string
  end

  tool :publish, description: "publish an SSE event", params: :NoteIn do |msg|
    seq = emit_event("note", JSON.object([JSON.kv("msg", JSON.str(msg))]))
    "#{seq}/#{latest_event_seq()}"
  end
end"##;

    let ir = compile("ev_srv.rbst", src).expect("compile event_stream server");
    assert_eq!(ir.effective_events_route(), Some("/events"));
    let files = emit_files(&ir);
    assert!(files.contains_key("src/events.rs"), "must emit src/events.rs");
    assert!(files["Cargo.toml"].contains("futures"), "Cargo.toml must include futures");
    assert!(!files["src/events.rs"].contains("unsafe"), "src/events.rs must have zero unsafe");
    assert!(files["src/events.rs"].contains("pub const RING_CAP: usize = 64;"));
    assert!(files["src/events.rs"].contains("pub const KEEPALIVE_SECS: u64 = 15;"));

    // Verify /events is mounted BEFORE auth middleware on the router.
    let main_rs = &files["src/main.rs"];
    let ev_pos = main_rs.find(r#".route("/events", axum::routing::get(events::sse_handler))"#)
        .expect("main.rs must mount /events");
    let auth_pos = main_rs.find(".layer(axum::middleware::from_fn(require_bearer))")
        .expect("main.rs must apply require_bearer");
    assert!(ev_pos < auth_pos, "/events must be wrapped inside auth middleware");

    // Verify emit_part_files includes events.rs and client_rs propagates EVENTS_ROUTE.
    let part_files = emit_part_files(&ir);
    assert!(part_files.contains_key("events.rs"), "emit_part_files must include events.rs");
    let client = client_rs(&ir, "ev_srv", "ev_srv_cli").expect("client_rs must succeed");
    assert!(
        client.source.contains(r#""/events""#),
        "client_rs must propagate effective_events_route"
    );

    // Executable oracle: compile emitted crate and run generated events::tests unit tests.
    let dir = temp_dir("ev_unit");
    for (rel, content) in &files {
        let full = dir.join(rel);
        if let Some(parent) = full.parent() {
            std::fs::create_dir_all(parent).expect("mkdir");
        }
        std::fs::write(&full, content).expect("write file");
    }
    let target_dir = smoke_target_dir();
    let test_out = run_cargo_locked(&["test", "events::"], &dir.join("Cargo.toml"), &target_dir);
    assert!(
        test_out.status.success(),
        "emitted events:: tests failed:\nSTDOUT:\n{}\nSTDERR:\n{}",
        String::from_utf8_lossy(&test_out.stdout),
        String::from_utf8_lossy(&test_out.stderr)
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn command_stdin_max_concurrent_and_list_ops_e2e() {
    let bad_stdin = r#"mcp "bad_stdin" do
  command :sh do
    bin "/bin/sh"
  end
  tool :t, description: "bad" do
    command(:sh, ["-c", "cat"], stdin: 42).stdout
  end
end"#;
    let err = compile("bad_stdin.rbst", bad_stdin).expect_err("non-string stdin must fail");
    assert_eq!(err.diagnostics[0].code.as_deref(), Some("E-COMMAND"));

    let src = r##"mcp "cmd_stdin_srv", version: "0.1.0" do
  set :rust, :none
  transport :stdio
  setting :tag, type: :string, default: "tail"

  command :sh do
    bin "/bin/sh"
    env_clear true
    pass_env ["PATH"]
    max_concurrent 2
  end

  params :EchoIn do
    field :body, :string
  end

  tool :pipe_stdin, description: "pipe stdin through cat", params: :EchoIn do |body|
    base = ["-c"]
    more = ["cat", "ignored_extra"]
    argv = base.concat(more.take(1))
    out = command(:sh, argv, stdin: body)
    out.stdout
  end

  tool :broken_pipe, description: "ignore broken pipe when child exits early", params: :EchoIn do |body|
    argv = ["skip", "-c", "printf ok"].drop(1)
    out = command(:sh, argv, stdin: body)
    out.stdout
  end

  tool :array_reuse_local, description: "reuse local String after array literal without E0382", params: :EchoIn do |body|
    tag = setting(:tag)
    trimmed = body.chomp
    items = [trimmed, tag]
    "#{items.join(",")}|#{trimmed}"
  end
end"##;
    let ir = compile("cmd_stdin.rbst", src).expect("compile cmd_stdin");
    assert_eq!(ir.commands[0].max_concurrent, Some(2));
    let files = emit_files(&ir);
    let cmds_rs = &files["src/commands.rs"];
    assert!(cmds_rs.contains("Stdio::piped()"), "emits Stdio::piped()");
    assert!(cmds_rs.contains("tokio::sync::Semaphore::new(2)"), "emits Semaphore(2)");
    assert!(cmds_rs.contains("AsyncWriteExt"), "imports AsyncWriteExt");
    assert!(cmds_rs.contains("BrokenPipe"), "handles BrokenPipe");

    let dir = temp_dir("cmd_stdin_e2e");
    for (rel, content) in &files {
        let full = dir.join(rel);
        if let Some(parent) = full.parent() {
            std::fs::create_dir_all(parent).expect("mkdir");
        }
        std::fs::write(&full, content).expect("write file");
    }
    let target_dir = smoke_target_dir();
    let build = run_cargo_locked(&["build"], &dir.join("Cargo.toml"), &target_dir);
    assert!(
        build.status.success(),
        "cargo build --locked failed:\nSTDOUT:\n{}\nSTDERR:\n{}",
        String::from_utf8_lossy(&build.stdout),
        String::from_utf8_lossy(&build.stderr)
    );

    let bin_path = target_dir.join("debug").join("cmd_stdin_srv");
    let mut child = Command::new(&bin_path)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn cmd_stdin_srv");
    let mut stdin = child.stdin.take().expect("stdin");
    let mut reader = BufReader::new(child.stdout.take().expect("stdout"));

    let init = send_rpc(&mut stdin, &mut reader, &serde_json::json!({
        "jsonrpc": "2.0", "id": 1, "method": "initialize",
        "params": { "protocolVersion": "2025-03-26", "capabilities": {}, "clientInfo": { "name": "t", "version": "0.1.0" } }
    }));
    assert!(init.get("result").is_some(), "init: {init}");
    writeln!(stdin, r#"{{"jsonrpc":"2.0","method":"notifications/initialized"}}"#).expect("write init");
    stdin.flush().expect("flush");

    let r1 = send_rpc(&mut stdin, &mut reader, &serde_json::json!({
        "jsonrpc": "2.0", "id": 2, "method": "tools/call",
        "params": { "name": "pipe_stdin", "arguments": { "body": "hello-from-stdin\nline2" } }
    }));
    let (is_err, txt) = tool_text(&r1);
    assert!(!is_err, "pipe_stdin failed: {txt}");
    assert_eq!(txt, "hello-from-stdin\nline2");

    let r2 = send_rpc(&mut stdin, &mut reader, &serde_json::json!({
        "jsonrpc": "2.0", "id": 3, "method": "tools/call",
        "params": { "name": "broken_pipe", "arguments": { "body": "x".repeat(4096) } }
    }));
    let (is_err, txt) = tool_text(&r2);
    assert!(!is_err, "broken_pipe failed: {txt}");
    assert_eq!(txt, "ok");

    let r3 = send_rpc(&mut stdin, &mut reader, &serde_json::json!({
        "jsonrpc": "2.0", "id": 4, "method": "tools/call",
        "params": { "name": "array_reuse_local", "arguments": { "body": "hello\n" } }
    }));
    let (is_err, txt) = tool_text(&r3);
    assert!(!is_err, "array_reuse_local failed: {txt}");
    assert_eq!(txt, "hello,tail|hello");

    drop(stdin);
    let _ = child.kill();
    let _ = child.wait();
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn mcp_body_lowerer_wires_json_base64_time_crypto_contract() {
    let src = r#"mcp "stdlib_mcp" do
  set :rust, :none
  setting :tag, type: :string, default: "v1"
  params :In do
    field :raw, :string
  end
  tool :inspect, description: "exercise mcp stdlib contract", params: :In do |raw|
    tag = setting(:tag)
    t0 = Time.now_ms
    Time.sleep_ms(1)
    dt = Time.elapsed_ms(t0)
    ok = JSON.valid?(raw)
    doc = JSON.parse(raw)
    a = doc.get("meta")["name"].as_str
    b = doc.str("title")
    n = doc.int("count")
    n2 = doc.get("count").as_i64
    fl = doc.bool("flag")
    fl2 = doc.get("flag").as_bool
    arr = doc.get("items").array
    first_item = doc.get("items").at(0).to_s
    ks = doc.keys
    pres = doc.present?
    val = doc.valid?
    emp = doc.empty?
    b64 = Base64.encode(tag)
    h1 = Crypto.sha256_hex(b)
    h2 = Crypto.hex_encode(a)
    JSON.object([
      JSON.kv("ok", JSON.bool(ok && fl && fl2 && pres && val && !emp)),
      JSON.kv("n", JSON.int(n + n2 + dt + arr.length + ks.length)),
      JSON.kv("s", JSON.str(first_item + b64 + h1 + h2)),
      JSON.kv("arr", JSON.array([JSON.escape(tag)])),
      JSON.kv("opt", JSON.opt_str(nil)),
    ])
  end
end"#;
    let ir = compile("stdlib_mcp.rbst", src).expect("mcp stdlib contract compiles");
    let code = &ir.tools[0].body.rust_code;
    for needle in [
        "r2r_time_now_ms()",
        "r2r_time_sleep_ms(",
        "r2r_time_elapsed_ms(",
        "r2r_json_valid(",
        "R2rJson::parse(",
        ".get(",
        ".at(",
        ".str_field(",
        ".as_str_val()",
        ".int_field(",
        ".as_i64_val()",
        ".bool_field(",
        ".as_bool_val()",
        ".array()",
        ".keys()",
        ".is_present()",
        ".is_valid()",
        ".is_empty()",
        ".to_json_string()",
        "r2r_base64_encode(",
        "r2r_crypto_sha256_hex(",
        "r2r_crypto_hex_encode(",
        "r2r_json_object(",
        "r2r_json_kv(",
        "r2r_json_array(",
        "r2r_json_escape(",
        "r2r_json_str(",
    ] {
        assert!(code.contains(needle), "expected {needle} in lowered code:\n{code}");
    }
    for tag in [
        "json_helpers",
        "json_read",
        "base64_helpers",
        "time_helpers",
        "crypto_sha256",
        "crypto_hex",
    ] {
        assert!(ir.stdlib_runtime.contains(tag), "missing stdlib_runtime tag {tag}: {:?}", ir.stdlib_runtime);
    }
}

