use r2r_core::types::{ScalarType, Type};
use r2r_core::Domain;
use r2r_rmcp::emit::{client_rs, client_rs_for_contract, ClientOpSpec, ClientParamSpec};
use r2r_rmcp::{compile, emit_files, RmcpDomain};

#[test]
fn bind_host_safely_escapes_ipv6_and_special_chars_with_port_setting() {
    let ipv6_src = r##"
mcp "demo_srv", version: "0.1.0" do
  setting :http_port, env: "DEMO_PORT", type: :i64, default: 8790

  tool :ping, description: "Ping" do
    body do
      "pong"
    end
  end

  transport :http, port: setting(:http_port), bind: "[::1]"
end
"##;
    let ir = compile("ipv6.rbst", ipv6_src).expect("bracketed IPv6 spec should compile");
    let files = emit_files(&ir);
    let main_rs = &files["src/main.rs"];
    assert!(
        main_rs.contains(r#"TcpListener::bind(format!("{}:{}", "[::1]", port)).await?"#),
        "expected safely quoted IPv6 bind_host, got:\n{main_rs}"
    );

    let bare_ipv6 = ipv6_src.replace("bind: \"[::1]\"", "bind: \"::1\"");
    let ir_bare = compile("bare_ipv6.rbst", &bare_ipv6).expect("bare IPv6 spec should compile");
    let bare_main = &emit_files(&ir_bare)["src/main.rs"];
    assert!(
        bare_main.contains(r#"TcpListener::bind(format!("{}:{}", "[::1]", port)).await?"#),
        "bare IPv6 should be bracketed consistently, got:\n{bare_main}"
    );

    let literal_port_ipv6 = r##"
mcp "demo_srv", version: "0.1.0" do
  tool :ping, description: "Ping" do
    body do
      "pong"
    end
  end
  transport :http, port: 8791, bind: "::1"
end
"##;
    let ir_lit = compile("lit_ipv6.rbst", literal_port_ipv6).expect("literal port IPv6 compiles");
    assert!(emit_files(&ir_lit)["src/main.rs"]
        .contains(r#"TcpListener::bind("[::1]:8791").await?"#));

    let special_src = r##"
mcp "demo_srv", version: "0.1.0" do
  setting :http_port, env: "DEMO_PORT", type: :i64, default: 8790

  tool :ping, description: "Ping" do
    body do
      "pong"
    end
  end

  transport :http, port: setting(:http_port), bind: "127.0.0.1\"\\{evil}"
end
"##;
    let ir_special = compile("special.rbst", special_src).expect("special bind compiles");
    let special_main = &emit_files(&ir_special)["src/main.rs"];
    assert!(
        special_main.contains(r#"format!("{}:{}", "127.0.0.1\"\\{evil}", port)"#),
        "quotes/backslashes/braces must be safely escaped as a Rust string literal:\n{special_main}"
    );
    assert!(!special_main.contains("{evil}:{port}"));
}

#[test]
fn rejects_undeclared_auth_setting_and_port_setting_with_e_rmcp_unknown_setting() {
    let missing_auth = r##"
mcp "demo_srv", version: "0.1.0" do
  setting :http_port, env: "DEMO_PORT", type: :i64, default: 8790
  tool :ping, description: "Ping" do
    body do
      "pong"
    end
  end
  transport :http, port: setting(:http_port), auth_setting: :missing_token
end
"##;
    let err = RmcpDomain
        .check("missing_auth.rbst", missing_auth)
        .expect_err("undeclared auth_setting must fail check");
    assert_eq!(
        err.diagnostics[0].code.as_deref(),
        Some("E-RMCP-UNKNOWN-SETTING")
    );
    assert!(
        err.to_string().contains("missing_token"),
        "error should name missing auth_setting, got: {err}"
    );

    let missing_port = r##"
mcp "demo_srv", version: "0.1.0" do
  setting :api_token, env: "DEMO_TOKEN", secret: true
  tool :ping, description: "Ping" do
    body do
      "pong"
    end
  end
  transport :http, port: setting(:missing_port), auth_setting: :api_token
end
"##;
    let err = RmcpDomain
        .check("missing_port.rbst", missing_port)
        .expect_err("undeclared port setting must fail check");
    assert_eq!(
        err.diagnostics[0].code.as_deref(),
        Some("E-RMCP-UNKNOWN-SETTING")
    );
    assert!(
        err.to_string().contains("missing_port"),
        "error should name missing port setting, got: {err}"
    );
}

#[test]
fn rejects_incompatible_port_and_auth_setting_types_and_accepts_valid_declarations() {
    let bad_port_type = r##"
mcp "demo_srv", version: "0.1.0" do
  setting :http_port, env: "DEMO_PORT", default: "8790"
  tool :ping, description: "Ping" do
    body do
      "pong"
    end
  end
  transport :http, port: setting(:http_port)
end
"##;
    let err = RmcpDomain
        .check("bad_port.rbst", bad_port_type)
        .expect_err("string port setting must be rejected");
    assert_eq!(
        err.diagnostics[0].code.as_deref(),
        Some("E-RMCP-INVALID-SETTING")
    );

    let optional_auth = r##"
mcp "demo_srv", version: "0.1.0" do
  setting :token, env: "DEMO_TOKEN", optional: true
  tool :ping, description: "Ping" do
    body do
      "pong"
    end
  end
  transport :http, port: 8790, auth_setting: :token
end
"##;
    let err = RmcpDomain
        .check("opt_auth.rbst", optional_auth)
        .expect_err("optional auth_setting must be rejected");
    assert_eq!(
        err.diagnostics[0].code.as_deref(),
        Some("E-RMCP-INVALID-SETTING")
    );

    let valid = r##"
mcp "demo_srv", version: "0.1.0" do
  setting :port, env: "DEMO_PORT", type: :i32, default: 8795
  setting :token, env: "DEMO_TOKEN", secret: true
  tool :ping, description: "Ping" do
    body do
      "pong"
    end
  end
  transport :http, port: setting(:port), bind: "127.0.0.1", auth_setting: :token
end
"##;
    RmcpDomain
        .check("valid.rbst", valid)
        .expect("valid port_setting and auth_setting must pass check");
    let files = RmcpDomain
        .emit("valid.rbst", valid)
        .expect("valid port_setting and auth_setting must emit");
    assert!(files["src/main.rs"].contains("fn http_port() -> Result<u16, String>"));
    assert!(files["src/main.rs"].contains("async fn require_bearer("));
}

#[test]
fn emits_streamable_http_client_for_http_mcp_ir() {
    let src = r##"
mcp "ledger_mcp", version: "0.1.0" do
  setting :token, env: "LEDGER_TOKEN", secret: true
  setting :http_port, env: "LEDGER_PORT", type: :i64, default: 9400

  params :PostParams do
    field :account, :string
    field :amount, :i64
    field :dry_run, :bool
    field :tags, :string_list
    field :memo, :string, optional: true
    field :refs, :i64_list, optional: true
  end

  tool :health, description: "Health check" do
    body do
      "ok"
    end
  end

  tool :post_entry, params: :PostParams, description: "Post ledger entry" do
    body do |account, amount, dry_run, tags, memo, refs|
      "#{account}:#{amount}"
    end
  end

  transport :http, port: setting(:http_port), bind: "0.0.0.0", path: "/mcp", auth_setting: :token
end
"##;
    let ir = compile("ledger.rbst", src).expect("ledger HTTP spec should compile");
    let artifact = client_rs(&ir, "ledger", "daemon").expect("client_rs should succeed for HTTP");

    assert_eq!(artifact.default_addr.as_deref(), Some("127.0.0.1:9400"));
    let code = &artifact.source;
    assert!(code.contains(r#"const DEFAULT_ADDR: &str = "127.0.0.1:9400";"#));
    assert!(code.contains(r#"const ADDR_VAR: &str = "LEDGER_ADDR";"#));
    assert!(code.contains(r#"const AUTH_VAR: &str = "LEDGER_TOKEN";"#));
    assert!(code.contains("pub fn set_addr(flag: Option<String>)"));
    assert!(code.contains("impl StreamableHttpClient for TcpHttpClient"));
    assert!(code.contains(".auth_header(token)"));
    assert!(code.contains("pub async fn health() -> Result<String, String>"));
    assert!(code.contains("    let args = serde_json::Map::new();"));
    assert!(code.contains(
        "pub async fn post_entry(account: String, amount: i64, dry_run: bool, tags: Vec<String>, memo: Option<String>, refs: Option<Vec<i64>>) -> Result<String, String>"
    ));
    assert!(code.contains("    if let Some(v) = memo {"));
    assert!(code.contains(r#"        args.insert("memo".to_string(), serde_json::json!(v));"#));
    assert!(code.contains(r#"    args.insert("account".to_string(), serde_json::json!(account));"#));

    for dep in [
        "rmcp",
        "hyper",
        "hyper-util",
        "http-body-util",
        "bytes",
        "http",
        "futures",
        "sse-stream",
        "serde_json",
        "tokio",
    ] {
        assert!(artifact.deps.contains_key(dep), "missing client dep `{dep}`");
    }
    assert!(artifact.deps["rmcp"].contains("=3.10.0"));
    assert!(artifact.deps["rmcp"].contains("transport-streamable-http-client"));
}

#[test]
fn client_rs_refuses_stdio_servers_with_e_rmcp_client_http() {
    let stdio_src = r##"
mcp "stdio_srv", version: "0.1.0" do
  tool :ping, description: "Ping" do
    body do
      "pong"
    end
  end
  transport :stdio
end
"##;
    let ir = compile("stdio.rbst", stdio_src).expect("stdio server should compile");
    let err = client_rs(&ir, "stdio_part", "daemon")
        .expect_err("client_rs must reject :stdio transport");
    assert_eq!(
        err.diagnostics[0].code.as_deref(),
        Some("E-RMCP-CLIENT-HTTP")
    );
}

#[test]
fn client_rs_for_contract_has_no_default_addr_and_emits_typed_ops() {
    let ops = vec![
        ClientOpSpec {
            name: "search_records".to_string(),
            params: vec![
                ClientParamSpec {
                    name: "query".to_string(),
                    ty: Type::string(),
                    optional: false,
                },
                ClientParamSpec {
                    name: "limit".to_string(),
                    ty: Type::i64(),
                    optional: true,
                },
                ClientParamSpec {
                    name: "weights".to_string(),
                    ty: Type::list(Type::Scalar(ScalarType::F64)),
                    optional: false,
                },
            ],
        },
        ClientOpSpec {
            name: "status".to_string(),
            params: vec![],
        },
    ];
    let artifact = client_rs_for_contract("remote_store", "orchestrator", &ops);
    assert_eq!(artifact.default_addr, None);
    assert!(!artifact.source.contains("const DEFAULT_ADDR"));
    assert!(!artifact.source.contains("const AUTH_VAR"));
    assert!(artifact.source.contains(r#"const ADDR_VAR: &str = "REMOTE_STORE_ADDR";"#));
    assert!(artifact.source.contains(r#""remote-store-addr""#));
    assert!(artifact.source.contains(
        "pub async fn search_records(query: String, limit: Option<i64>, weights: Vec<f64>) -> Result<String, String>"
    ));
    assert!(artifact.source.contains("pub async fn status() -> Result<String, String>"));
    assert!(artifact.deps.contains_key("rmcp"));
}

#[test]
fn binding_relative_path_resolves_canonical_and_lexical_fallback() {
    // 1. Lexical normalization fallback when target does not exist on disk.
    let synth_bind = r##"
module SynthLib
  crate "helper-lib", path: "../../helper-lib"

  rust "helper_lib::ping()"
  sig { returns(String) }
  def self.ping = raise(NotImplementedError)
end
"##;
    let spec = r2r_rmcp::reader::bindings::parse_binding_source(
        "synth_lib",
        "/virtual/ws/app/bindings/synth_lib.rb",
        synth_bind,
    )
    .expect("synthetic binding should parse");
    assert_eq!(spec.crates.len(), 1);
    assert_eq!(spec.crates[0].path.as_deref(), Some("../../helper-lib"));
    assert_eq!(
        r2r_rmcp::emit::cargo::resolve_crate_path(&spec.path, spec.crates[0].path.as_deref().unwrap()),
        "/virtual/ws/helper-lib"
    );

    // 2. Real on-disk canonicalization relative to bindings/<name>.rb parent directory.
    let uniq = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let root = std::env::temp_dir().join(format!("r2r_rmcp_bind_path_{}_{}", std::process::id(), uniq));
    let _ = std::fs::remove_dir_all(&root);
    let lib_dir = root.join("libs/core_lib");
    let app_dir = root.join("apps/demo_srv");
    std::fs::create_dir_all(&lib_dir).unwrap();
    std::fs::create_dir_all(app_dir.join("bindings")).unwrap();
    std::fs::write(lib_dir.join("Cargo.toml"), "[package]\nname = \"core-lib\"\n").unwrap();
    std::fs::write(
        app_dir.join("bindings/core_bind.rb"),
        r##"
module CoreBind
  crate "core-lib", path: "../../../libs/core_lib"

  rust "core_lib::version()"
  sig { returns(String) }
  def self.version = raise(NotImplementedError)
end
"##,
    )
    .unwrap();
    let dsl_src = r##"
mcp "demo_srv", version: "0.1.0" do
  use_bindings :core_bind
  tool :ver, description: "Return version" do
    body do
      CoreBind.version
    end
  end
  transport :stdio
end
"##;
    let dsl_path = app_dir.join("demo_srv.rbst");
    std::fs::write(&dsl_path, dsl_src).unwrap();

    let ir = compile(&dsl_path.to_string_lossy(), dsl_src).expect("spec with binding should compile");
    let files = emit_files(&ir);
    let canon_lib = std::fs::canonicalize(&lib_dir).unwrap();
    let expected = format!(r#"core-lib = {{ path = "{}" }}"#, canon_lib.display());
    assert!(
        files["Cargo.toml"].contains(&expected),
        "expected canonical path in Cargo.toml, got:\n{}",
        files["Cargo.toml"]
    );
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn optional_and_default_fields_emit_consistent_server_and_client_types() {
    let src = r##"
mcp "query_srv", version: "0.1.0" do
  params :QueryParams do
    field :path, :string
    field :all, :bool, optional: true, default: false
    field :verbose, :bool, default: false
    field :limit, :i64, default: 50
  end

  tool :run_query, params: :QueryParams, description: "Run query" do
    body do |path, all, verbose, limit|
      "#{path}:#{verbose}:#{limit}"
    end
  end

  transport :http, port: 7460
end
"##;
    let ir = compile("query.rbst", src).expect("query spec should compile");
    let files = emit_files(&ir);
    let types_rs = &files["src/types.rs"];
    assert!(types_rs.contains("pub all: Option<bool>"), "types.rs={types_rs}");
    assert!(types_rs.contains("fn default_query_params_all() -> Option<bool> {\n    Some(false)\n}"), "types.rs={types_rs}");
    assert!(types_rs.contains("pub verbose: bool"), "types.rs={types_rs}");
    assert!(types_rs.contains("fn default_query_params_verbose() -> bool {\n    false\n}"), "types.rs={types_rs}");
    assert!(types_rs.contains("pub limit: i64"), "types.rs={types_rs}");
    assert!(types_rs.contains("fn default_query_params_limit() -> i64 {\n    50\n}"), "types.rs={types_rs}");

    let client = client_rs(&ir, "query", "cli").expect("client_rs should succeed");
    assert!(
        client.source.contains(
            "pub async fn run_query(path: String, all: Option<bool>, verbose: Option<bool>, limit: Option<i64>) -> Result<String, String>"
        ),
        "client.rs={}",
        client.source
    );
    assert!(client.source.contains("if let Some(v) = all {"));
    assert!(client.source.contains("if let Some(v) = verbose {"));
    assert!(client.source.contains("if let Some(v) = limit {"));
}

#[test]
fn parity_http_resource_heredoc_async_extern_and_list_any_predicate() {
    let src = r##"
mcp "ops_srv", version: "0.1.0" do
  rust_crate "demo_io", "0.10"
  rust_fn :watch_events, from: :bridge, args: [:i64], returns: :string, async: true
  rust_fn :run_cmd, from: :runner, args: [:string], returns: :string

  setting :port, env: "OPS_PORT", type: :i64, default: 7450
  setting :api_token, env: "OPS_TOKEN", secret: true

  helper :checked, args: [:string], returns: :string do |out|
    raise out if out.start_with?("error:")
    out
  end

  params :RunParams do
    field :params, :string_list, default: []
    field :since, :i64, default: 0
  end

  tool :run_job, params: :RunParams, description: "Run job" do
    body do |params, since|
      raise "bad param" if params.any? { |p| p.include?("\n") || !p.include?("=") }
      checked(rust(:run_cmd, params.join("\n")))
    end
  end

  tool :watch, params: :RunParams, description: "Watch events", read_only: true do
    body do |params, since|
      rust(:watch_events, since)
    end
  end

  resource :guide, uri: "ops://guide", title: "Ops guide",
           mime_type: "text/markdown", audience: ["assistant"] do
    body do
      <<~MD
        # Ops Guide
        1. Call run_job.
      MD
    end
  end

  transport :http, port: setting(:port), bind: "0.0.0.0", auth_setting: :api_token,
            allowed_hosts: ["127.0.0.1", "localhost"]
end
"##;
    let ir = compile("ops.rbst", src).expect("ops spec should compile");
    let files = emit_files(&ir);
    let main_rs = &files["src/main.rs"];
    assert!(main_rs.contains(r#".with_allowed_hosts(["127.0.0.1", "localhost"])"#), "main.rs={main_rs}");
    assert!(main_rs.contains("require_bearer"), "main.rs={main_rs}");
    assert!(main_rs.contains("rmcp::model::Role::Assistant"), "main.rs={main_rs}");
    assert!(main_rs.contains("bridge::watch_events(since).await"), "main.rs={main_rs}");
    assert!(main_rs.contains("params.iter().any(|p|"), "main.rs={main_rs}");
    assert!(files["Cargo.toml"].contains(r#"demo_io = "0.10""#));

    let client = client_rs(&ir, "ops", "ops-cli").expect("client_rs should succeed");
    assert_eq!(client.default_addr.as_deref(), Some("127.0.0.1:7450"));
    assert!(client.source.contains(r#"const AUTH_VAR: &str = "OPS_TOKEN";"#));
}

#[test]
fn rust_fn_accepts_crate_and_super_module_paths_without_rust_file() {
    let src = r##"
mcp "rig_mcp", version: "0.1.0" do
  rust_fn :list_outputs, from: "crate::midi_rig::runtime", args: [], returns: :string
  rust_fn :send_cc, from: "crate::midi_rig::runtime", args: [:string, :i64, :i64, :i64], returns: :string
  rust_fn :shared_ping, from: "super::shared", args: [], returns: :string

  params :Empty do
  end

  params :CcParams do
    field :port, :string
    field :channel, :i64
    field :cc, :i64
    field :value, :i64
  end

  tool :outputs, params: :Empty, description: "List outputs", read_only: true do
    body do
      rust(:list_outputs)
    end
  end

  tool :cc, params: :CcParams, description: "Send CC" do
    body do |port, channel, cc, value|
      send_cc(port, channel, cc, value)
    end
  end

  tool :ping, params: :Empty, description: "Ping", read_only: true do
    body do
      rust(:shared_ping)
    end
  end
end
"##;
    let ir = compile("rig_mcp.rbst", src).expect("module-path rust_fn should compile");
    assert!(ir.rust_files.is_empty(), "should not require rust_file");
    let files = emit_files(&ir);
    let main_rs = &files["src/main.rs"];
    assert!(
        main_rs.contains("crate::midi_rig::runtime::list_outputs()"),
        "expected crate::midi_rig::runtime::list_outputs() in main.rs:\n{main_rs}"
    );
    assert!(
        main_rs.contains("crate::midi_rig::runtime::send_cc(&*port, channel, cc, value)"),
        "expected direct call crate::midi_rig::runtime::send_cc(...) in main.rs:\n{main_rs}"
    );
    assert!(
        main_rs.contains("super::shared::shared_ping()"),
        "expected super::shared::shared_ping() in main.rs:\n{main_rs}"
    );
    assert!(!main_rs.contains("mod midi_rig;"));
    assert!(!main_rs.contains("mod shared;"));
}

#[test]
fn rust_fn_rejects_invalid_from_module_paths_with_e_extern() {
    let invalid_froms = [
        r#""std::process""#,
        r#""foo::bar""#,
        r#""crate::""#,
        r#""super::""#,
        r#""crate::a::""#,
        r#""crate::::a""#,
        r#""crate::1bad""#,
        r#""crate::a; std::process::exit(1)""#,
        r#""""#,
        r#""plain_mod""#,
        r#"42"#,
        r#":"bad;sym""#,
    ];
    for bad in invalid_froms {
        let src = format!(
            "mcp \"bad_ext\", version: \"0.1.0\" do\n  rust_fn :f, from: {bad}, args: [], returns: :string\nend\n"
        );
        let err = compile("bad_ext.rbst", &src)
            .expect_err(&format!("expected E-EXTERN for from: {bad}"));
        assert!(
            err.diagnostics.iter().any(|d| d.code.as_deref() == Some("E-EXTERN")),
            "expected E-EXTERN for from: {bad}, got: {err:?}"
        );
    }
}
