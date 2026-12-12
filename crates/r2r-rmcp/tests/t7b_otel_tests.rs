use r2r_rmcp::{compile, emit_files, emit_part_files};

#[test]
fn parses_http_telemetry_otel_and_emits_locked_crate() {
    let src = r##"
mcp "billing_mcp" do
  transport :http, port: 8080, path: "/mcp"
  telemetry :otel, service: "my-mcp"

  params :AddInput do
    field :a, :i64
    field :b, :i64
  end

  tool :add, description: "Add two numbers", params: :AddInput do
    body do |a, b|
      "#{a + b}"
    end
  end

  resource :status, uri: "status://health", mime_type: "text/plain" do
    body do
      "ok"
    end
  end
end
"##;
    let ir = compile("billing_mcp.rbst", src).expect("HTTP telemetry MCP spec compiles");
    let cfg = ir.telemetry.as_ref().expect("telemetry config populated");
    assert!(ir.has_telemetry());
    assert!(cfg.otel);
    assert!(cfg.request_id);
    assert_eq!(cfg.service_name.as_deref(), Some("my-mcp"));

    let files = emit_files(&ir);
    let otel_rs = files.get("src/otel.rs").expect("src/otel.rs emitted");
    assert!(otel_rs.contains(r#"DEFAULT_SERVICE_NAME: &str = "my-mcp""#));
    assert!(otel_rs.contains("pub async fn apply_trace("));
    assert!(otel_rs.contains("pub async fn apply_request_id("));
    assert!(!otel_rs.contains("hex::encode") && !otel_rs.contains("::hex::"), "must not depend on hex crate");
    assert!(!otel_rs.contains("unsafe "), "must contain zero unsafe blocks");

    let main_rs = files.get("src/main.rs").expect("src/main.rs emitted");
    assert!(main_rs.contains("pub mod otel;"));
    assert!(main_rs.contains(".layer(axum::middleware::from_fn(crate::otel::apply_trace))"));
    assert!(main_rs.contains(".layer(axum::middleware::from_fn(crate::otel::apply_request_id))"));
    assert!(main_rs.contains(r#""mcp.tool.call""#));
    assert!(main_rs.contains(r#""mcp.tool.name""#));
    assert!(main_rs.contains(r#""mcp.resource.read""#));
    assert!(main_rs.contains(r#""mcp.resource.uri""#));
    assert!(main_rs.contains(r#"meta.get("traceparent")"#));
    assert!(!main_rs.contains("hex::"));
    assert!(!main_rs.contains("unsafe "));

    let cargo_toml = files.get("Cargo.toml").expect("Cargo.toml emitted");
    assert!(cargo_toml.contains(r#"ring = "0.17""#));
    assert!(
        files.contains_key("Cargo.lock"),
        "Cargo.lock must remain pinned to vetted/Cargo.lock with zero lockfile edits"
    );

    let parts = emit_part_files(&ir);
    assert!(parts.contains_key("otel.rs"), "part_files emits otel.rs");
}

#[test]
fn parses_stdio_telemetry_otel_without_axum_and_keeps_lockfile_pinned() {
    let src = r##"
mcp "local_cli_mcp" do
  transport :stdio
  telemetry :otel, service: "my-stdio-mcp", request_id: false

  tool :ping, description: "Ping" do
    body do
      "pong"
    end
  end

  resource :info, uri: "info://app" do
    body do
      "ready"
    end
  end
end
"##;
    let ir = compile("local_cli_mcp.rbst", src).expect("stdio telemetry MCP spec compiles");
    let cfg = ir.telemetry.as_ref().expect("telemetry config populated");
    assert!(!cfg.request_id);
    assert_eq!(cfg.service_name.as_deref(), Some("my-stdio-mcp"));

    let files = emit_files(&ir);
    let otel_rs = files.get("src/otel.rs").expect("src/otel.rs emitted");
    assert!(otel_rs.contains(r#"DEFAULT_SERVICE_NAME: &str = "my-stdio-mcp""#));
    assert!(
        !otel_rs.contains("axum::"),
        "stdio src/otel.rs must have zero axum references"
    );
    assert!(!otel_rs.contains("apply_request_id"));
    assert!(!otel_rs.contains("hex::encode") && !otel_rs.contains("::hex::"));
    assert!(!otel_rs.contains("unsafe "));

    let main_rs = files.get("src/main.rs").expect("src/main.rs emitted");
    assert!(main_rs.contains("pub mod otel;"));
    assert!(main_rs.contains(r#""mcp.tool.call""#));
    assert!(main_rs.contains(r#""mcp.resource.read""#));
    assert!(main_rs.contains("crate::otel::parse_traceparent"));
    assert!(!main_rs.contains("axum::"));

    let cargo_toml = files.get("Cargo.toml").expect("Cargo.toml emitted");
    assert!(cargo_toml.contains(r#"ring = "0.17""#));
    assert!(!cargo_toml.contains("axum ="));
    assert!(
        files.contains_key("Cargo.lock"),
        "stdio telemetry server must still emit pinned Cargo.lock"
    );
}

#[test]
fn http_telemetry_request_id_false_omits_request_id_layer() {
    let src = r##"
mcp "no_rid_mcp" do
  transport :http, port: 8081, path: "/mcp"
  telemetry :otel, request_id: false

  tool :hello, description: "Hello" do
    body do
      "hi"
    end
  end
end
"##;
    let ir = compile("no_rid_mcp.rbst", src).expect("compiles");
    let files = emit_files(&ir);
    let otel_rs = files.get("src/otel.rs").expect("src/otel.rs emitted");
    assert!(otel_rs.contains(r#"DEFAULT_SERVICE_NAME: &str = "no_rid_mcp""#));
    assert!(otel_rs.contains("pub async fn apply_trace("));
    assert!(!otel_rs.contains("apply_request_id"));

    let main_rs = files.get("src/main.rs").expect("src/main.rs emitted");
    assert!(main_rs.contains(".layer(axum::middleware::from_fn(crate::otel::apply_trace))"));
    assert!(!main_rs.contains("apply_request_id"));
}

#[test]
fn task_spawn_propagates_trace_context_with_and_without_auth() {
    let src_no_auth = r##"
mcp "task_otel" do
  transport :http, port: 8082, path: "/mcp"
  telemetry :otel, service: "task-svc"

  tool :slow_job, description: "Long running job", task: true do
    body do
      "done"
    end
  end
end
"##;
    let ir = compile("task_otel.rbst", src_no_auth).expect("task telemetry compiles");
    let files = emit_files(&ir);
    let main_rs = files.get("src/main.rs").expect("src/main.rs emitted");
    assert!(main_rs.contains("let __otel_ctx = crate::otel::current_trace_context();"));
    assert!(main_rs.contains("__with_optional_trace(__otel_ctx, async move {"));
    assert!(main_rs.contains("crate::otel::with_trace_context(c, fut).await"));
    assert!(files.contains_key("Cargo.lock"));

    let src_with_auth = r##"
mcp "task_auth_otel" do
  transport :http, port: 8083, path: "/mcp"
  telemetry :otel, service: "task-auth-svc"
  auth do
    scope :run, bit: 0
    role :worker, scopes: [:run]
  end

  tool :slow_job, description: "Protected job", task: true, require_scope: :run do
    body do
      "done"
    end
  end
end
"##;
    let ir2 = compile("task_auth_otel.rbst", src_with_auth).expect("task + auth + otel compiles");
    let files2 = emit_files(&ir2);
    let main_rs2 = files2.get("src/main.rs").expect("src/main.rs emitted");
    assert!(main_rs2.contains("let __auth_p = auth::current_principal();"));
    assert!(main_rs2.contains("let __otel_ctx = crate::otel::current_trace_context();"));
    assert!(main_rs2.contains(
        "auth::with_optional_principal(__auth_p, __with_optional_trace(__otel_ctx, async move {"
    ));
    assert!(files2.contains_key("Cargo.lock"));
}

#[test]
fn plain_mcp_without_telemetry_emits_zero_otel_code() {
    let src = r##"
mcp "plain_mcp" do
  transport :http, port: 8090, path: "/mcp"

  tool :echo, description: "Echo" do
    body do
      "ok"
    end
  end

  resource :ping, uri: "ping://ok" do
    body do
      "pong"
    end
  end
end
"##;
    let ir = compile("plain_mcp.rbst", src).expect("plain MCP compiles");
    assert!(!ir.has_telemetry());
    let files = emit_files(&ir);
    assert!(!files.contains_key("src/otel.rs"));
    let main_rs = files.get("src/main.rs").expect("src/main.rs emitted");
    assert!(!main_rs.contains("crate::otel::"));
    assert!(!main_rs.contains("mod otel;"));
    assert!(!main_rs.contains("__mcp_trace_context"));
    let cargo_toml = files.get("Cargo.toml").expect("Cargo.toml emitted");
    assert!(!cargo_toml.contains("ring ="));
    assert!(files.contains_key("Cargo.lock"));

    let parts = emit_part_files(&ir);
    assert!(!parts.contains_key("otel.rs"));
}

#[test]
fn rejects_duplicate_and_invalid_telemetry_declarations() {
    let dup = r##"
mcp "dup_otel" do
  telemetry :otel, service: "a"
  telemetry :otel, service: "b"
end
"##;
    let err = compile("dup_otel.rbst", dup).expect_err("duplicate telemetry must fail");
    assert!(
        err.to_string().contains("E-TELEMETRY-DUP"),
        "expected E-TELEMETRY-DUP, got: {err}"
    );

    let unknown = r##"
mcp "bad_otel" do
  telemetry :datadog
end
"##;
    let err2 = compile("bad_otel.rbst", unknown).expect_err("unknown backend must fail");
    assert!(
        err2.to_string().contains("E-TELEMETRY"),
        "expected E-TELEMETRY, got: {err2}"
    );

    let bad_opt = r##"
mcp "bad_opt_otel" do
  telemetry :otel, bogus: true
end
"##;
    let err3 = compile("bad_opt_otel.rbst", bad_opt).expect_err("unknown option must fail");
    assert!(
        err3.to_string().contains("E-TELEMETRY-OPT"),
        "expected E-TELEMETRY-OPT, got: {err3}"
    );
}

fn run_cargo_locked_check(dir: &std::path::Path) -> std::process::Output {
    let target_dir = std::env::temp_dir().join("r2r_rmcp_emit_smoke_target");
    let _ = std::fs::create_dir_all(&target_dir);
    let manifest = dir.join("Cargo.toml");
    let run = |offline: bool| {
        let mut cmd = std::process::Command::new("cargo");
        cmd.arg("check").arg("--locked");
        if offline {
            cmd.arg("--offline");
        }
        cmd.arg("--manifest-path")
            .arg(&manifest)
            .env("CARGO_TARGET_DIR", &target_dir)
            .env("RUSTFLAGS", "-Dwarnings");
        cmd.output().expect("cargo check should execute")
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

fn write_emitted_crate(tag: &str, files: &std::collections::BTreeMap<String, String>) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("r2r_rmcp_otel_{tag}_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    for (rel, body) in files {
        let full = dir.join(rel);
        if let Some(parent) = full.parent() {
            std::fs::create_dir_all(parent).expect("create parent dirs");
        }
        std::fs::write(&full, body).expect("write emitted file");
    }
    dir
}

#[test]
fn emitted_http_and_stdio_telemetry_crates_compile_locked_without_warnings() {
    let http_src = r##"
mcp "otel_http_live" do
  transport :http, port: 8089, path: "/mcp"
  telemetry :otel, service: "otel-http-live"

  params :EchoInput do
    field :msg, :string
  end

  tool :echo, description: "Echo a message", params: :EchoInput do
    body do |msg|
      "echo:#{msg}"
    end
  end

  tool :slow_echo, description: "Background task", task: true do
    body do
      "done"
    end
  end

  resource :health, uri: "status://health", mime_type: "text/plain" do
    body do
      "ok"
    end
  end
end
"##;
    let http_ir = compile("otel_http_live.rbst", http_src).expect("HTTP otel spec compiles");
    let http_files = emit_files(&http_ir);
    assert!(http_files.contains_key("Cargo.lock"), "HTTP otel crate must be locked");
    let http_dir = write_emitted_crate("http", &http_files);
    let http_out = run_cargo_locked_check(&http_dir);
    assert!(
        http_out.status.success(),
        "HTTP telemetry crate failed cargo check --locked -Dwarnings:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&http_out.stdout),
        String::from_utf8_lossy(&http_out.stderr)
    );
    let _ = std::fs::remove_dir_all(&http_dir);

    let stdio_src = r##"
mcp "otel_stdio_live" do
  transport :stdio
  telemetry :otel, service: "otel-stdio-live", request_id: false

  tool :ping, description: "Ping" do
    body do
      "pong"
    end
  end

  resource :info, uri: "info://version", mime_type: "text/plain" do
    body do
      "1.0"
    end
  end
end
"##;
    let stdio_ir = compile("otel_stdio_live.rbst", stdio_src).expect("stdio otel spec compiles");
    let stdio_files = emit_files(&stdio_ir);
    assert!(stdio_files.contains_key("Cargo.lock"), "stdio otel crate must be locked");
    let stdio_dir = write_emitted_crate("stdio", &stdio_files);
    let stdio_out = run_cargo_locked_check(&stdio_dir);
    assert!(
        stdio_out.status.success(),
        "stdio telemetry crate failed cargo check --locked -Dwarnings:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&stdio_out.stdout),
        String::from_utf8_lossy(&stdio_out.stderr)
    );
    let _ = std::fs::remove_dir_all(&stdio_dir);
}
