//! Negative `E-SECRET-LEAK`, usage-gating, and offline `--locked` compile-oracle tests for CT-4c (`r2r-rmcp`).

use r2r_rmcp::{compile, emit_files};
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::process::Command;

fn assert_secret_leak(label: &str, src: &str) {
    let err = compile("ct4c.rbst", src)
        .expect_err(&format!("{label}: expected E-SECRET-LEAK compile failure"));
    let has_code = err
        .diagnostics
        .iter()
        .any(|d| d.code.as_deref() == Some("E-SECRET-LEAK"));
    assert!(has_code, "{label}: expected E-SECRET-LEAK diagnostic, got: {err}");
}

fn wrap_body_compiler_tool(body: &str) -> String {
    format!(
        r##"
mcp "sec_core", version: "0.1.0" do
  transport :http, port: 8080
  event_stream "/events"
  params :SecIn do
    field :tok, :secret_string
    field :raw, :secret_bytes
  end
  tool :check, params: :SecIn, description: "Check" do |tok, raw|
    {body}
  end
end
"##
    )
}

fn wrap_mcp_lowerer_tool(body: &str) -> String {
    format!(
        r##"
mcp "sec_mcp", version: "0.1.0" do
  transport :http, port: 8080
  setting :tag, env: "TAG", default: "v1"
  secret :api_key, env: "API_KEY"
  event_stream "/events"
  command :echo do
    bin "/bin/echo"
  end
  params :SecIn do
    field :tok, :secret_string
    field :raw, :secret_bytes
  end
  tool :check, params: :SecIn, description: "Check" do |tok, raw|
    _tag = setting(:tag)
    {body}
  end
end
"##
    )
}

#[test]
fn body_compiler_path_rejects_all_secret_sinks_and_leaks() {
    let cases = [
        ("interp param", r#""tok=#{tok}""#),
        ("interp local", r#"s = SecretString.new("abc"); "v=#{s}""#),
        ("if cond", r#"if tok then "yes" else "no" end"#),
        ("unless cond", r#"unless tok then "no" else "yes" end"#),
        ("while cond", r#"while tok; end; "ok""#),
        ("bang cond", r#"if !tok then "no" else "yes" end"#),
        ("eq cmp", r#"if tok == "abc" then "yes" else "no" end"#),
        ("ne cmp", r#"if tok != "abc" then "yes" else "no" end"#),
        ("lt cmp", r#"if tok < "abc" then "yes" else "no" end"#),
        ("to_s", r#"tok.to_s"#),
        ("inspect", r#"raw.inspect"#),
        ("concat", r#"tok + "x""#),
        ("implicit return", r#"tok"#),
        ("implicit copy return", r#"copy = tok; copy"#),
        ("explicit return", r#"return tok"#),
        ("raise", r#"raise tok"#),
        ("log", r#"log(tok); "ok""#),
        ("notify", r#"notify(tok); "ok""#),
        ("write_file", r#"write_file("/tmp/x", tok); "ok""#),
        ("emit_event", r#"emit_event("k", tok); "ok""#),
        ("json", r#"json(tok)"#),
        ("text", r#"text tok"#),
        ("progress", r#"progress tok; "ok""#),
        ("result", r#"result tok"#),
    ];
    for (label, body) in cases {
        assert_secret_leak(&format!("BodyCompiler/{label}"), &wrap_body_compiler_tool(body));
    }
}

#[test]
fn body_compiler_path_rejects_secret_tool_return_and_output_decl() {
    let bad_ret = r##"
mcp "bad_ret" do
  tool :leak, description: "Leak", returns: :secret_string do
    SecretString.new("nope")
  end
end
"##;
    assert_secret_leak("tool returns :secret_string", bad_ret);

    let bad_out = r##"
mcp "bad_out" do
  params :SecretOut do
    field :tok, :secret_string
  end
  tool :leak, description: "Leak", output: :SecretOut do
    "nope"
  end
end
"##;
    assert_secret_leak("tool output with secret field", bad_out);
}

#[test]
fn mcp_lowerer_path_rejects_all_secret_sinks_and_leaks() {
    let cases = [
        ("interp param", r#""tok=#{tok}""#),
        ("interp secret setting", r#"k = secret(:api_key); "k=#{k}""#),
        ("interp SecretString.new", r#"s = SecretString.new("abc"); "v=#{s}""#),
        ("interp SecretBytes.new", r#"b = SecretBytes.new("abc"); "v=#{b}""#),
        ("if cond", r#"if tok then "yes" else "no" end"#),
        ("unless cond", r#"unless tok then "no" else "yes" end"#),
        ("while cond", r#"while tok; end; "ok""#),
        ("bang cond", r#"if !tok then "no" else "yes" end"#),
        ("and cond", r#"if tok && true then "yes" else "no" end"#),
        ("eq cmp", r#"if tok == "abc" then "yes" else "no" end"#),
        ("ne cmp", r#"if tok != "abc" then "yes" else "no" end"#),
        ("lt cmp", r#"if tok < "abc" then "yes" else "no" end"#),
        ("ge cmp", r#"if tok >= "abc" then "yes" else "no" end"#),
        ("to_s", r#"tok.to_s"#),
        ("inspect", r#"raw.inspect"#),
        ("concat", r#"tok + "x""#),
        ("text", r#"text(tok)"#),
        ("json scalar", r#"json(tok)"#),
        ("json hash", r#"json({ token: tok })"#),
        ("json kw", r#"json(token: tok)"#),
        ("result", r#"result(token: tok)"#),
        ("implicit return", r#"copy = tok; copy"#),
        ("implicit secret setting return", r#"secret(:api_key)"#),
        ("explicit return", r#"return tok"#),
        ("raise", r#"raise tok"#),
        ("log", r#"log(tok); "ok""#),
        ("notify", r#"notify(tok); "ok""#),
        ("progress message", r#"progress(1, total: 2, message: tok); "ok""#),
        ("emit_event", r#"emit_event("k", tok); "ok""#),
        ("write_file", r#"write_file("/tmp/x", tok); "ok""#),
        ("command argv", r#"out = command(:echo, [tok]); out.stdout"#),
        ("command stdin", r#"out = command(:echo, ["ok"], stdin: tok); out.stdout"#),
        ("command env", r#"out = command(:echo, ["ok"], env: [tok]); out.stdout"#),
    ];
    for (label, body) in cases {
        assert_secret_leak(&format!("McpBodyLowerer/{label}"), &wrap_mcp_lowerer_tool(body));
    }
}

#[test]
fn secret_runtime_and_deps_are_strictly_usage_gated() {
    let plain = r##"
mcp "plain_srv", version: "0.1.0" do
  tool :ping, description: "Ping" do
    "pong"
  end
end
"##;
    let plain_ir = compile("plain.rbst", plain).expect("plain spec compiles");
    let plain_files = emit_files(&plain_ir);
    assert!(!plain_files.contains_key("src/secret_rt.rs"));
    assert!(!plain_files["Cargo.toml"].contains("subtle ="));
    assert!(!plain_files["Cargo.toml"].contains("zeroize ="));

    let ct_only = r##"
mcp "ct_only_srv", version: "0.1.0" do
  tool :cmp, description: "Compare" do
    if Crypto.ct_eq("a", "a") then "ok" else "no" end
  end
end
"##;
    let ct_ir = compile("ct.rbst", ct_only).expect("ct_only compiles");
    let ct_files = emit_files(&ct_ir);
    assert!(ct_files.contains_key("src/secret_rt.rs"));
    assert!(ct_files["src/secret_rt.rs"].contains("subtle::ConstantTimeEq"));
    assert!(!ct_files["src/secret_rt.rs"].contains("R2rSecretString"));
    assert!(ct_files["Cargo.toml"].contains(r#"subtle = "2""#));
    assert!(!ct_files["Cargo.toml"].contains("zeroize ="));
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

fn run_cargo_check_locked(manifest: &std::path::Path, target_dir: &std::path::Path) -> std::process::Output {
    let run = |offline: bool| {
        let mut cmd = Command::new("cargo");
        cmd.args(["check", "--locked"]);
        if offline {
            cmd.arg("--offline");
        }
        cmd.arg("--manifest-path")
            .arg(manifest)
            .env("CARGO_TARGET_DIR", target_dir)
            .env("RUSTFLAGS", "-Dwarnings");
        cmd.output().expect("cargo check should run")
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
fn positive_secret_and_ct_eq_both_lowerers_compile_cleanly_offline_locked() {
    let src = r##"
mcp "secret_oracle", version: "0.1.0" do
  set :rust, :none
  setting :tag, env: "ORACLE_TAG", default: "v1"
  secret :api_key, env: "ORACLE_API_KEY"
  setting :typed_key, env: "ORACLE_TYPED_KEY", type: :secret_string, default: "fallback"

  params :VerifyParams do
    field :token, :secret_string
    field :raw, :secret_bytes
  end

  helper :ct_match, args: [:secret_string, :string], returns: :bool do |sec, expected|
    Crypto.ct_eq(sec, expected)
  end

  tool :verify_core, params: :VerifyParams, description: "Verify on BodyCompiler path" do |token, raw|
    expected = SecretString.new("super-secret")
    raw_ref = SecretBytes.new([1, 2, 3])
    if Crypto.ct_eq(token, expected) && Crypto.ct_eq(raw, raw_ref) && !token.empty? && ct_match(token, "super-secret")
      "ok"
    else
      "denied"
    end
  end

  tool :verify_mcp, params: :VerifyParams, description: "Verify on McpBodyLowerer path" do |token, raw|
    tag = setting(:tag)
    expected = SecretString.new("super-secret")
    key_from_env = secret(:api_key)
    typed = setting(:typed_key)
    raw_ref = SecretBytes.new("bytes")
    ok = Crypto.ct_eq(token, expected) && Crypto.ct_eq(token, key_from_env) && Crypto.ct_eq(token, typed) && Crypto.ct_eq(raw, raw_ref)
    if ok && token.length > 0
      text("ok:#{tag}")
    else
      text("denied:#{tag}")
    end
  end
end
"##;
    let ir = compile("secret_oracle.rbst", src).expect("secret oracle spec should compile");
    let files = emit_files(&ir);
    assert!(files.contains_key("src/secret_rt.rs"));
    assert!(files["src/secret_rt.rs"].contains("subtle::ConstantTimeEq"));
    assert!(files["src/secret_rt.rs"].contains("zeroize::Zeroizing"));
    assert!(files["Cargo.toml"].contains(r#"subtle = "2""#));
    assert!(files["Cargo.toml"].contains(r#"zeroize = "1""#));
    assert!(files.contains_key("Cargo.lock"), "vetted Cargo.lock must cover subtle + zeroize");
    assert!(files["src/types.rs"].contains("#[derive(Debug, Clone, Deserialize, JsonSchema)]"));
    assert!(!files["src/types.rs"].contains("Serialize, Deserialize, JsonSchema)]\npub struct VerifyParams"));

    let dir = std::env::temp_dir().join(format!("r2r_rmcp_ct4c_oracle_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("create temp dir");
    write_emitted(&dir, &files);

    let target = std::env::temp_dir().join("r2r_rmcp_emit_smoke_target");
    std::fs::create_dir_all(&target).expect("create target dir");
    let out = run_cargo_check_locked(&dir.join("Cargo.toml"), &target);
    let _ = std::fs::remove_dir_all(&dir);
    assert!(
        out.status.success(),
        "emitted secret_oracle crate failed cargo check --locked -Dwarnings:\nSTDOUT:\n{}\nSTDERR:\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

fn wrap_opt_body_compiler_tool(body: &str) -> String {
    format!(
        r##"
mcp "opt_sec_core", version: "0.1.0" do
  transport :http, port: 8080
  params :OptSecIn do
    field :opt_sec, :secret_string, optional: true
  end
  tool :check, params: :OptSecIn, description: "Check" do |opt_sec|
    {body}
  end
end
"##
    )
}

fn wrap_opt_mcp_lowerer_tool(body: &str) -> String {
    format!(
        r##"
mcp "opt_sec_mcp", version: "0.1.0" do
  transport :http, port: 8080
  setting :opt_sec, env: "OPT_SEC", type: :secret_string, optional: true
  tool :check, description: "Check" do
    opt_sec = setting(:opt_sec)
    {body}
  end
end
"##
    )
}

#[test]
fn opt_secret_rejects_boolean_conditions_on_both_lowerers() {
    let cases = [
        ("if cond", r#"if opt_sec then "yes" else "no" end"#),
        ("unless cond", r#"unless opt_sec then "no" else "yes" end"#),
        ("while cond", r#"while opt_sec; end; "ok""#),
        ("bang cond", r#"if !opt_sec then "no" else "yes" end"#),
        ("and cond", r#"if opt_sec && true then "yes" else "no" end"#),
        ("or bool", r#"if opt_sec || true then "yes" else "no" end"#),
        ("or bool assign", r#"x = opt_sec || true; "no""#),
    ];
    for (label, body) in cases {
        assert_secret_leak(&format!("BodyCompiler/opt/{label}"), &wrap_opt_body_compiler_tool(body));
        assert_secret_leak(&format!("McpBodyLowerer/opt/{label}"), &wrap_opt_mcp_lowerer_tool(body));
    }
}

#[test]
fn positive_opt_secret_checks_and_coalesce_compile_cleanly_offline_locked() {
    let src = r##"
mcp "opt_secret_oracle", version: "0.1.0" do
  set :rust, :none
  setting :tag, env: "ORACLE_TAG", default: "v1"
  setting :opt_sec, env: "ORACLE_OPT_SEC", type: :secret_string, optional: true

  params :OptVerifyParams do
    field :opt_tok, :secret_string, optional: true
  end

  tool :verify_core_opt, params: :OptVerifyParams, description: "OptSecret on BodyCompiler" do |opt_tok|
    fallback = opt_tok || SecretString.new("x")
    has_val = opt_tok.present? && !opt_tok.nil? && opt_tok != nil && !(opt_tok == nil)
    if has_val && Crypto.ct_eq(fallback, "x")
      "ok"
    else
      "missing"
    end
  end

  tool :verify_mcp_opt, description: "OptSecret on McpBodyLowerer" do
    tag = setting(:tag)
    opt_sec = setting(:opt_sec)
    fallback = opt_sec || SecretString.new("x")
    has_val = opt_sec.present? && !opt_sec.nil? && opt_sec != nil && !(opt_sec == nil)
    if has_val && Crypto.ct_eq(fallback, "x")
      text("ok:#{tag}")
    else
      text("missing:#{tag}")
    end
  end
end
"##;
    let ir = compile("opt_secret_oracle.rbst", src).expect("opt_secret_oracle spec should compile");
    let files = emit_files(&ir);
    assert!(files.contains_key("src/secret_rt.rs"));
    assert!(files.contains_key("Cargo.lock"));

    let dir = std::env::temp_dir().join(format!("r2r_rmcp_ct4c_opt_oracle_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("create temp dir");
    write_emitted(&dir, &files);

    let target = std::env::temp_dir().join("r2r_rmcp_emit_smoke_target");
    std::fs::create_dir_all(&target).expect("create target dir");
    let out = run_cargo_check_locked(&dir.join("Cargo.toml"), &target);
    let _ = std::fs::remove_dir_all(&dir);
    assert!(
        out.status.success(),
        "emitted opt_secret_oracle crate failed cargo check --locked -Dwarnings:\nSTDOUT:\n{}\nSTDERR:\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn receiver_methods_and_block_params_propagate_secret_taint_without_false_positives() {
    let leak_cases = [
        ("strip_sink", r#"puts tok.strip; "ok""#),
        ("strip_assign", r#"x = tok.strip; x"#),
        ("downcase_sink", r#"log(tok.downcase); "ok""#),
        ("slice_sink", r#"raise tok.slice(0, 2)"#),
        ("bytes_sink", r#"log(raw.bytes); "ok""#),
        ("array_each_block", r#"[tok].each { |x| log(x) }; "ok""#),
        ("bytes_map_block", r#"raw.bytes.map { |b| puts b }; "ok""#),
        ("safe_nav_strip", r#"text tok&.strip"#),
    ];
    for (label, body) in leak_cases {
        assert_secret_leak(&format!("BodyCompilerTaint/{label}"), &wrap_body_compiler_tool(body));
    }
    for (label, body) in [("clone_sink", r#"text(tok.clone)"#), ("dup_assign", r#"x = tok.dup; text(x)"#)] {
        assert_secret_leak(&format!("McpTaint/{label}"), &wrap_mcp_lowerer_tool(body));
    }

    let safe_src = r##"
mcp "safe_predicates", version: "0.1.0" do
  transport :http, port: 8080
  params :SecIn do
    field :tok, :secret_string
    field :opt_tok, :secret_string, optional: true
  end
  tool :check, params: :SecIn, description: "Check" do |tok, opt_tok|
    if !opt_tok.nil? && opt_tok.present? && !tok.empty? && tok.length > 0 && Crypto.ct_eq(tok, "abc")
      "ok"
    else
      "no"
    end
  end
end
"##;
    compile("safe_predicates.rbst", safe_src).expect("safe secret predicates and Crypto.ct_eq must compile");
}
