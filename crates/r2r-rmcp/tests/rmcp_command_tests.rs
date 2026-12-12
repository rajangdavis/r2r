use r2r_core::effects::EffectPolicyPass;
use r2r_core::invariants::{CompilePolicy, InvariantPass};
use r2r_core::reflect::Effect;
use r2r_core::{Domain, Profiler};
use r2r_rmcp::{compile, emit_files, emit_part_files, RmcpDomain};
use serde_json::Value;
use std::io::{BufRead, BufReader, Write};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};

static COUNTER: AtomicUsize = AtomicUsize::new(0);

fn temp_dir(tag: &str) -> PathBuf {
    let n = COUNTER.fetch_add(1, Ordering::SeqCst);
    let dir = std::env::temp_dir().join(format!(
        "r2r_rmcp_cmd_{tag}_{}_{}",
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

#[test]
fn command_validation_rejects_invalid_decls_and_calls() {
    let dup = r#"
mcp "dup_cmd" do
  command :jj do
    bin "jj"
  end
  command :jj do
    bin "jj"
  end
end
"#;
    let err = compile("dup.rbst", dup).expect_err("duplicate command must fail");
    assert_eq!(err.diagnostics[0].code.as_deref(), Some("E-DUP-COMMAND"));

    let missing_bin = r#"
mcp "no_bin" do
  command :jj do
    env_clear true
  end
end
"#;
    let err = compile("no_bin.rbst", missing_bin).expect_err("missing bin must fail");
    assert_eq!(err.diagnostics[0].code.as_deref(), Some("E-COMMAND"));

    let bad_name = r#"
mcp "bad_name" do
  command :BadName do
    bin "jj"
  end
end
"#;
    let err = compile("bad_name.rbst", bad_name).expect_err("non-snake_case name must fail");
    assert_eq!(err.diagnostics[0].code.as_deref(), Some("E-COMMAND"));

    let bad_directive = r#"
mcp "bad_dir" do
  command :jj do
    bin "jj"
    max_stdout 100
  end
end
"#;
    let err = compile("bad_dir.rbst", bad_directive).expect_err("unknown directive must fail");
    assert_eq!(err.diagnostics[0].code.as_deref(), Some("E-COMMAND"));
    assert!(
        err.diagnostics[0].message.contains("max_stdout"),
        "msg: {}",
        err.diagnostics[0].message
    );

    let bad_timeout = r#"
mcp "bad_to" do
  command :jj do
    bin "jj"
    default_timeout_secs 60
    max_timeout_secs 30
  end
end
"#;
    let err = compile("bad_to.rbst", bad_timeout).expect_err("default > max timeout must fail");
    assert_eq!(err.diagnostics[0].code.as_deref(), Some("E-COMMAND"));

    let zero_bytes = r#"
mcp "zero_bytes" do
  command :jj do
    bin "jj"
    max_stdout_bytes 0
  end
end
"#;
    let err = compile("zero_bytes.rbst", zero_bytes).expect_err("0 max_stdout_bytes must fail");
    assert_eq!(err.diagnostics[0].code.as_deref(), Some("E-COMMAND"));

    let undeclared = r#"
mcp "undeclared" do
  command :jj do
    bin "jj"
  end
  tool :run, description: "Run", returns: :string, effects: [:proc, :fallible, :async] do
    out = command(:nope, ["status"])
    out.stdout
  end
end
"#;
    let err = compile("undeclared.rbst", undeclared).expect_err("undeclared command must fail");
    assert_eq!(err.diagnostics[0].code.as_deref(), Some("E-COMMAND"));
    assert!(
        err.diagnostics[0].message.contains("jj"),
        "should list declared commands: {}",
        err.diagnostics[0].message
    );

    let unknown_kw = r#"
mcp "bad_kw" do
  command :jj do
    bin "jj"
  end
  tool :run, description: "Run", returns: :string, effects: [:proc, :fallible, :async] do
    out = command(:jj, ["status"], shell: true)
    out.stdout
  end
end
"#;
    let err = compile("bad_kw.rbst", unknown_kw).expect_err("unknown kwarg must fail");
    assert_eq!(err.diagnostics[0].code.as_deref(), Some("E-COMMAND"));
    assert!(err.diagnostics[0].message.contains("shell"));

    let non_symbol = r#"
mcp "non_sym" do
  command :jj do
    bin "jj"
  end
  tool :run, description: "Run", returns: :string, effects: [:proc, :fallible, :async] do
    out = command("jj", ["status"])
    out.stdout
  end
end
"#;
    let err = compile("non_sym.rbst", non_symbol).expect_err("string arg0 must fail");
    assert_eq!(err.diagnostics[0].code.as_deref(), Some("E-COMMAND"));
}

#[test]
fn command_enforces_proc_effect_and_works_in_mcp_fragment() {
    let sneaky = r#"
mcp "sneaky_cmd" do
  command :jj do
    bin "jj"
  end
  tool :run, description: "Run", returns: :string, effects: [:pure] do
    out = command(:jj, ["status"])
    out.stdout
  end
end
"#;
    let mut prof = Profiler::new("sneaky.rbst", sneaky.len());
    let (table, files) = RmcpDomain
        .compile_emit("sneaky.rbst", sneaky, &mut prof)
        .expect("compile_emit succeeds before invariant pass");
    let err = EffectPolicyPass
        .check(&table, &files, &CompilePolicy::default())
        .expect_err("EffectPolicyPass must reject undeclared :proc");
    assert_eq!(err.diagnostics[0].code.as_deref(), Some("E-EFFECT-UNDECLARED"));
    assert!(err.diagnostics[0].message.contains("proc"));

    // Fragment dsl: :mcp with command :probe + pure-DSL T12A stdlib + setting
    let dir = temp_dir("frag_mcp");
    let frag_src = r#"
fragment dsl: :mcp do
  command :probe do
    bin "/bin/sh"
    bin_env "PROBE_BIN"
    env_clear true
    pass_env ["PATH", "HOME"]
    fixed_env "NO_COLOR" => "1"
    max_stdout_bytes 1024
    max_stderr_bytes 512
    default_timeout_secs 5
    max_timeout_secs 15
  end

  helper :exec_probe, args: [:string, :string], returns: R2rCommandOutput, effects: [:io, :proc, :fallible, :async] do |root, rel|
    dir = Path.contained_join!(root, rel)
    command(:probe, ["-c", "echo hi"], cwd: dir)
  end
end
"#;
    std::fs::write(dir.join("cmds.rbst"), frag_src).expect("write cmds.rbst");
    let main_src = r##"
mcp "frag_srv", version: "0.1.0" do
  set :rust, :none
  use_dsl "cmds.rbst"
  setting :label, env: "LABEL", default: "ok"

  params :Req do
    field :root, :string
    field :rel, :string
  end

  tool :check_pure_caller, description: "Calls helper returning R2rCommandOutput via BodyCompiler", params: :Req, returns: :string, effects: [:io, :proc, :fallible, :async] do |root, rel|
    out = exec_probe(root, rel)
    Json.object([
      Json.kv("ok", Json.bool(out.ok?)),
      Json.kv("status", Json.int(out.status)),
      Json.kv("truncated", Json.bool(out.truncated?)),
      Json.kv("stdout", Json.str(out.stdout)),
      Json.kv("stderr", Json.str(out.stderr))
    ])
  end

  tool :check_mcp_caller, description: "Calls setting + command directly", params: :Req, returns: :string, effects: [:io, :proc, :fallible, :async] do |root, rel|
    lbl = setting(:label)
    out = command(:probe, ["-c", "echo hi"], cwd: Path.contained_join!(root, rel), env: [], redact: [])
    "#{lbl}:#{out.status}:#{out.ok?}:#{out.truncated?}:#{out.stdout}:#{out.stderr}"
  end
end
"##;
    let main_path = dir.join("server.rbst");
    std::fs::write(&main_path, main_src).expect("write server.rbst");
    let ir = compile(main_path.to_str().unwrap(), main_src).expect("fragment compile");
    assert!(ir.uses_commands());
    assert!(ir.find_command("probe").is_some());
    assert!(ir.stdlib_runtime.contains("path_contained"));
    assert!(ir.stdlib_runtime.contains("json_helpers"));
    assert!(ir.tools[0].effects.contains(&Effect::Proc));
    assert!(ir.tools[1].effects.contains(&Effect::Proc));

    let files = emit_files(&ir);
    assert!(files.contains_key("src/commands.rs"));
    assert!(files["src/main.rs"].contains("mod commands;"));
    let parts = emit_part_files(&ir);
    assert!(parts.contains_key("commands.rs"));

    // Server without commands must NOT emit src/commands.rs or mod commands;
    let plain = compile("plain.rbst", r#"mcp "plain" do
  tool :ping, description: "Ping" do
    "pong"
  end
end
"#).unwrap();
    assert!(!plain.uses_commands());
    let plain_files = emit_files(&plain);
    assert!(!plain_files.contains_key("src/commands.rs"));
    assert!(!plain_files["src/main.rs"].contains("mod commands;"));
    let _ = std::fs::remove_dir_all(&dir);
}

fn send_rpc(stdin: &mut impl Write, reader: &mut BufReader<impl std::io::Read>, msg: &Value) -> Value {
    let line = serde_json::to_string(msg).expect("serialize rpc");
    writeln!(stdin, "{line}").expect("write rpc line");
    stdin.flush().expect("flush rpc");
    let mut resp_line = String::new();
    loop {
        resp_line.clear();
        let n = reader.read_line(&mut resp_line).expect("read rpc line");
        assert!(n > 0, "EOF reading JSON-RPC response for {msg}");
        let trimmed = resp_line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let parsed: Value = serde_json::from_str(trimmed)
            .unwrap_or_else(|e| panic!("invalid JSON-RPC line {trimmed:?}: {e}"));
        if parsed.get("id").is_some() {
            return parsed;
        }
    }
}

fn tool_text(resp: &Value) -> (bool, String) {
    let result = resp.get("result").unwrap_or_else(|| panic!("missing result in {resp}"));
    let is_err = result.get("isError").and_then(Value::as_bool).unwrap_or(false);
    let text = result
        .get("content")
        .and_then(Value::as_array)
        .and_then(|arr| arr.first())
        .and_then(|c| c.get("text"))
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    (is_err, text)
}

#[test]
fn compiled_stdio_e2e_enforces_env_isolation_caps_timeout_and_redaction() {
    let dir = temp_dir("e2e_stdio");
    let work_root = dir.join("work_root");
    let sub_dir = work_root.join("repo_a");
    std::fs::create_dir_all(&sub_dir).expect("create sub_dir");

    let dsl = r##"
mcp "cmd_e2e_srv", version: "0.1.0" do
  set :rust, :none
  setting :mode, env: "PROBE_MODE", default: "e2e"

  command :probe do
    bin "/bin/sh"
    bin_env "PROBE_SH_BIN"
    env_clear true
    pass_env ["PATH", "PROBE_ALLOWED"]
    fixed_env "PROBE_FIXED" => "yes_fixed", "NO_COLOR" => "1"
    max_stdout_bytes 256
    max_stderr_bytes 256
    default_timeout_secs 2
    max_timeout_secs 5
  end

  params :EnvArgs do
    field :root, :string
    field :rel, :string
  end

  params :RedactArgs do
    field :secret, :string
    field :b64, :string
  end

  tool :env_check, description: "Verify env_clear, pass_env, fixed_env, per-call env, and cwd", params: :EnvArgs, returns: :string, effects: [:io, :proc, :fallible, :async] do |root, rel|
    m = setting(:mode)
    target = Path.contained_join!(root, rel)
    out = command(:probe, ["-c", 'printf "L=%s|A=%s|F=%s|C=%s|D=%s" "$LEAKED_PARENT_SECRET" "$PROBE_ALLOWED" "$PROBE_FIXED" "$PROBE_CALL" "$(pwd)"'], cwd: target, env: ["PROBE_CALL=from_call"])
    Json.object([
      Json.kv("mode", Json.str(m)),
      Json.kv("ok", Json.bool(out.ok?)),
      Json.kv("status", Json.int(out.status)),
      Json.kv("truncated", Json.bool(out.truncated?)),
      Json.kv("stdout", Json.str(out.stdout))
    ])
  end

  tool :cap_check, description: "Verify max_stdout_bytes caps output and sets truncated?", returns: :string, effects: [:proc, :fallible, :async] do
    out = command(:probe, ["-c", "i=0; while [ $i -lt 40 ]; do printf '0123456789abcdef'; i=$((i+1)); done"])
    Json.object([
      Json.kv("ok", Json.bool(out.ok?)),
      Json.kv("truncated", Json.bool(out.truncated?)),
      Json.kv("len", Json.int(out.stdout.length))
    ])
  end

  tool :timeout_check, description: "Verify timeout kills child and returns error", returns: :string, effects: [:proc, :fallible, :async] do
    out = command(:probe, ["-c", "sleep 30"], timeout_secs: 1)
    out.stdout
  end

  tool :redact_check, description: "Verify raw and base64 secret scrubbing", params: :RedactArgs, returns: :string, effects: [:proc, :fallible, :async] do |secret, b64|
    out = command(:probe, ["-c", 'printf "raw=%s b64=%s" "$S" "$B"; printf "err=%s eb64=%s" "$S" "$B" 1>&2'], env: ["S=#{secret}", "B=#{b64}"], redact: [secret])
    Json.object([
      Json.kv("stdout", Json.str(out.stdout)),
      Json.kv("stderr", Json.str(out.stderr))
    ])
  end

  params :BadEnvArgs do
    field :entry, :string
  end

  tool :bad_env_check, description: "Verify invalid per-call env entries are rejected", params: :BadEnvArgs, returns: :string, effects: [:proc, :fallible, :async] do |entry|
    out = command(:probe, ["-c", "echo should_not_run"], env: [entry])
    out.stdout
  end
end
"##;

    let ir = compile("cmd_e2e_srv.rbst", dsl).expect("compile e2e server");
    let files = emit_files(&ir);
    let crate_dir = dir.join("crate");
    for (rel, content) in &files {
        let full = crate_dir.join(rel);
        if let Some(parent) = full.parent() {
            std::fs::create_dir_all(parent).expect("mkdir");
        }
        std::fs::write(&full, content).expect("write emitted file");
    }

    let target_dir = smoke_target_dir();
    let build = run_cargo_locked(&["build"], &crate_dir.join("Cargo.toml"), &target_dir);
    assert!(
        build.status.success(),
        "cargo build --locked failed:\nSTDOUT:\n{}\nSTDERR:\n{}",
        String::from_utf8_lossy(&build.stdout),
        String::from_utf8_lossy(&build.stderr)
    );

    let bin_path = target_dir.join("debug").join("cmd_e2e_srv");
    assert!(bin_path.exists(), "expected built binary at {:?}", bin_path);

    let mut child = Command::new(&bin_path)
        .env("LEAKED_PARENT_SECRET", "super_secret_parent_leak")
        .env("PROBE_ALLOWED", "allowed_val")
        .env("PROBE_MODE", "strict")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn stdio mcp server");

    let mut stdin = child.stdin.take().expect("stdin");
    let stdout = child.stdout.take().expect("stdout");
    let mut reader = BufReader::new(stdout);

    // 1. Initialize handshake
    let init_resp = send_rpc(
        &mut stdin,
        &mut reader,
        &serde_json::json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-03-26",
                "capabilities": {},
                "clientInfo": { "name": "cmd-e2e", "version": "0.1.0" }
            }
        }),
    );
    assert!(init_resp.get("result").is_some(), "init failed: {init_resp}");
    writeln!(stdin, r#"{{"jsonrpc":"2.0","method":"notifications/initialized"}}"#).expect("write initialized");
    stdin.flush().expect("flush initialized");

    // 2. env_clear + pass_env + fixed_env + per-call env + cwd + setting + Path.contained_join!
    let env_resp = send_rpc(
        &mut stdin,
        &mut reader,
        &serde_json::json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "env_check",
                "arguments": { "root": work_root.to_str().unwrap(), "rel": "repo_a" }
            }
        }),
    );
    let (is_err, txt) = tool_text(&env_resp);
    assert!(!is_err, "env_check failed: {txt}");
    let payload: Value = serde_json::from_str(&txt).expect("env_check json");
    assert_eq!(payload["mode"], "strict");
    assert_eq!(payload["ok"], true);
    assert_eq!(payload["status"], 0);
    assert_eq!(payload["truncated"], false);
    let out_str = payload["stdout"].as_str().unwrap();
    assert!(out_str.starts_with("L=|A=allowed_val|F=yes_fixed|C=from_call|D="), "unexpected env stdout: {out_str:?}");
    assert!(!out_str.contains("super_secret_parent_leak"), "parent secret leaked: {out_str:?}");
    assert!(out_str.ends_with("repo_a"), "cwd not applied: {out_str:?}");

    // 3. max_stdout_bytes cap + truncated? == true
    let cap_resp = send_rpc(
        &mut stdin,
        &mut reader,
        &serde_json::json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": { "name": "cap_check", "arguments": {} }
        }),
    );
    let (is_err, txt) = tool_text(&cap_resp);
    assert!(!is_err, "cap_check failed: {txt}");
    let cap: Value = serde_json::from_str(&txt).expect("cap_check json");
    assert_eq!(cap["ok"], true);
    assert_eq!(cap["truncated"], true);
    assert_eq!(cap["len"], 256);

    // 4. Timeout kills child and returns isError: true
    let to_resp = send_rpc(
        &mut stdin,
        &mut reader,
        &serde_json::json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": { "name": "timeout_check", "arguments": {} }
        }),
    );
    let (is_err, txt) = tool_text(&to_resp);
    assert!(is_err, "timeout_check must return isError=true, got: {to_resp}");
    assert!(txt.contains("timed out"), "expected timeout error, got: {txt:?}");

    // 5. Secret redaction (raw + base64) across stdout & stderr
    // base64("ghp_TopSecretToken99") == "Z2hwX1RvcFNlY3JldFRva2VuOTk="
    let secret = "ghp_TopSecretToken99";
    let secret_b64 = "Z2hwX1RvcFNlY3JldFRva2VuOTk=";
    let red_resp = send_rpc(
        &mut stdin,
        &mut reader,
        &serde_json::json!({
            "jsonrpc": "2.0",
            "id": 5,
            "method": "tools/call",
            "params": {
                "name": "redact_check",
                "arguments": { "secret": secret, "b64": secret_b64 }
            }
        }),
    );
    let (is_err, txt) = tool_text(&red_resp);
    assert!(!is_err, "redact_check failed: {txt}");
    let red: Value = serde_json::from_str(&txt).expect("redact_check json");
    let r_out = red["stdout"].as_str().unwrap();
    let r_err = red["stderr"].as_str().unwrap();
    assert!(!r_out.contains(secret) && !r_out.contains(secret_b64), "stdout leaked secret: {r_out:?}");
    assert!(!r_err.contains(secret) && !r_err.contains(secret_b64), "stderr leaked secret: {r_err:?}");
    assert_eq!(r_out, "raw=[REDACTED] b64=[REDACTED]");
    assert_eq!(r_err, "err=[REDACTED] eb64=[REDACTED]");

    // 6. Invalid per-call env entries (missing '=', empty key, NUL in key/value) rejected
    for (idx, bad) in ["NO_EQUALS", "=empty_key", "BAD\0KEY=val", "GOOD=bad\0val"].iter().enumerate() {
        let resp = send_rpc(
            &mut stdin,
            &mut reader,
            &serde_json::json!({
                "jsonrpc": "2.0",
                "id": 6 + idx,
                "method": "tools/call",
                "params": { "name": "bad_env_check", "arguments": { "entry": bad } }
            }),
        );
        let (is_err, txt) = tool_text(&resp);
        assert!(is_err, "bad_env_check must reject {bad:?}, got: {resp}");
        assert!(txt.contains("env entry"), "unexpected bad_env error for {bad:?}: {txt:?}");
    }

    drop(stdin);
    let _ = child.kill();
    let _ = child.wait();
    let _ = std::fs::remove_dir_all(&dir);
}
