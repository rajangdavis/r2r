use r2r_compose::{
    compile, emit_crate, McpClientArtifact, PartArtifact, PartProvider, PartSpec,
};
use r2r_core::CompileError;
use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

static COUNTER: AtomicU64 = AtomicU64::new(1);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(tag: &str) -> Self {
        let id = COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "r2r_compose_client_only_{}_{}_{}",
            std::process::id(),
            tag,
            id
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp dir");
        Self { path: dir }
    }

    fn write(&self, rel: &str, content: &str) -> PathBuf {
        let full = self.path.join(rel);
        if let Some(p) = full.parent() {
            fs::create_dir_all(p).expect("create parent dir");
        }
        fs::write(&full, content).expect("write file");
        full
    }

    fn path_str(&self, rel: &str) -> String {
        self.path.join(rel).to_string_lossy().into_owned()
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

const REMOTE_MCP_SRC: &str = r#"
mcp "remote_srv", version: "0.1.0" do
  setting :port, env: "REMOTE_PORT", type: :i64, default: 7400
  params :PingParams do
    field :msg, :string
    field :verbose, :bool, default: false
  end
  tool :ping, params: :PingParams do
  end
  transport :http, port: setting(:port)
end
"#;

const WORKER_MCP_SRC: &str = r#"
mcp "worker_srv", version: "0.1.0" do
  setting :port, env: "WORKER_PORT", type: :i64, default: 7401
  params :RunParams do
    field :job, :string
  end
  tool :run_job, params: :RunParams do
  end
  transport :http, port: setting(:port)
end
"#;

struct RecordingProvider {
    compiled_parts: Arc<Mutex<Vec<String>>>,
    part_artifacts: BTreeMap<String, PartArtifact>,
    client_artifacts: BTreeMap<String, McpClientArtifact>,
}

impl PartProvider for RecordingProvider {
    fn compile_part(
        &self,
        part: &PartSpec,
        _resolved_path: &str,
        _source: &str,
    ) -> Result<Option<PartArtifact>, CompileError> {
        self.compiled_parts.lock().unwrap().push(part.name.clone());
        Ok(self.part_artifacts.get(&part.name).cloned())
    }

    fn compile_mcp_client(
        &self,
        provider_part: &PartSpec,
        _resolved_path: &str,
        _source: &str,
        _bin_name: &str,
    ) -> Result<Option<McpClientArtifact>, CompileError> {
        Ok(self.client_artifacts.get(&provider_part.name).cloned())
    }
}

fn mock_rmcp_server_artifact(name: &str, extra_dep: Option<(&str, &str)>) -> PartArtifact {
    let mut deps = BTreeMap::new();
    deps.insert(
        "rmcp".to_string(),
        r#"{ version = "=3.10.0", features = ["server", "transport-streamable-http-server"] }"#
            .to_string(),
    );
    deps.insert(
        "tokio".to_string(),
        r#"{ version = "1", features = ["full"] }"#.to_string(),
    );
    if let Some((k, v)) = extra_dep {
        deps.insert(k.to_string(), v.to_string());
    }
    PartArtifact {
        module_rs: format!(
            "pub async fn run() -> std::process::ExitCode {{\n    let _ = \"{name}\";\n    std::process::ExitCode::SUCCESS\n}}\n"
        ),
        deps,
        entry_async: true,
        serves: true,
        ..PartArtifact::new(String::new())
    }
}

fn mock_rmcp_client_artifact(prov: &str) -> McpClientArtifact {
    let mut deps = BTreeMap::new();
    deps.insert(
        "rmcp".to_string(),
        r#"{ version = "=3.10.0", features = ["client", "transport-streamable-http-client"] }"#
            .to_string(),
    );
    deps.insert(
        "hyper".to_string(),
        r#"{ version = "1", features = ["client", "http1"] }"#.to_string(),
    );
    deps.insert("sse-stream".to_string(), r#""0.2.4""#.to_string());
    deps.insert(
        "tokio".to_string(),
        r#"{ version = "1", features = ["full"] }"#.to_string(),
    );
    McpClientArtifact {
        source: format!(
            "#![allow(dead_code)]\npub fn set_addr(_flag: Option<String>) {{}}\npub async fn ping(msg: String, verbose: Option<bool>) -> Result<String, String> {{ Ok(format!(\"{prov}:{{msg}}:{{:?}}\", verbose)) }}\n"
        ),
        default_addr: Some("127.0.0.1:7400".to_string()),
        deps,
    }
}

#[test]
fn client_only_mcp_provider_skips_part_compile_and_merges_rmcp_features() {
    let dir = TempDir::new("skip_remote");
    dir.write("other/srv.rbst", REMOTE_MCP_SRC);
    dir.write("app/worker_srv.rbst", WORKER_MCP_SRC);
    let compose_src = r#"
compose :worker do
  part :remote_srv, "../other/srv.rbst", dsl: :mcp
  part :worker, "worker_srv.rbst", dsl: :mcp
  output :binary do
    serve :worker
    connect :worker, to: :remote_srv, over: :mcp
  end
end
"#;
    let compose_path = dir.path_str("app/compose.rbst");
    let (ir, analyzed) = compile(&compose_path, compose_src).expect("compose should analyze");

    let compiled_parts = Arc::new(Mutex::new(Vec::new()));
    let mut part_artifacts = BTreeMap::new();
    part_artifacts.insert(
        "remote_srv".to_string(),
        mock_rmcp_server_artifact(
            "remote_srv",
            Some(("local-storage", r#"{ path = "/abs/local-storage" }"#)),
        ),
    );
    part_artifacts.insert(
        "worker".to_string(),
        mock_rmcp_server_artifact("worker", None),
    );
    let mut client_artifacts = BTreeMap::new();
    client_artifacts.insert("remote_srv".to_string(), mock_rmcp_client_artifact("remote_srv"));

    let provider = RecordingProvider {
        compiled_parts: Arc::clone(&compiled_parts),
        part_artifacts,
        client_artifacts,
    };
    let files = emit_crate(&ir, &analyzed, &provider).expect("emit_crate should succeed");

    // compile_part must NOT be called for client-only remote_srv.
    assert_eq!(*compiled_parts.lock().unwrap(), vec!["worker".to_string()]);

    // Emitted files: client.rs present, remote_srv.rs absent, worker.rs present.
    assert!(files.contains_key("src/remote_srv/client.rs"));
    assert!(!files.contains_key("src/remote_srv.rs"));
    assert!(files.contains_key("src/worker.rs"));

    // main.rs declares remote_srv_client and worker, never mod remote_srv.
    let main_rs = &files["src/main.rs"];
    assert!(main_rs.contains("mod worker;"), "main.rs={main_rs}");
    assert!(
        main_rs.contains("#[path = \"remote_srv/client.rs\"]\nmod remote_srv_client;"),
        "main.rs={main_rs}"
    );
    assert!(!main_rs.contains("mod remote_srv;"), "main.rs={main_rs}");

    // Cargo.toml excludes remote_srv server-only dep, keeps client deps, unions rmcp features.
    let cargo_toml = &files["Cargo.toml"];
    assert!(!cargo_toml.contains("local-storage"), "Cargo.toml={cargo_toml}");
    assert!(cargo_toml.contains("hyper ="), "Cargo.toml={cargo_toml}");
    assert!(cargo_toml.contains("sse-stream ="), "Cargo.toml={cargo_toml}");
    assert!(
        cargo_toml.contains(
            r#"rmcp = { version = "=3.10.0", features = ["client", "server", "transport-streamable-http-client", "transport-streamable-http-server"] }"#
        ),
        "Cargo.toml={cargo_toml}"
    );
}

#[test]
fn served_mcp_provider_with_synthesized_cli_emits_both_and_merges_rmcp_deps() {
    let dir = TempDir::new("served_plus_cli");
    dir.write("app/srv.rbst", REMOTE_MCP_SRC);
    let compose_src = r#"
compose "combo-app" do
  part :daemon, "srv.rbst", dsl: :mcp
  part :cli, dsl: :cli
  output :binary do
    serve :daemon
    connect :cli, to: :daemon, over: :mcp
    entry :cli
  end
end
"#;
    let compose_path = dir.path_str("app/compose.rbst");
    let (ir, analyzed) = compile(&compose_path, compose_src).expect("compose should analyze");

    let compiled_parts = Arc::new(Mutex::new(Vec::new()));
    let mut part_artifacts = BTreeMap::new();
    part_artifacts.insert(
        "daemon".to_string(),
        mock_rmcp_server_artifact("daemon", None),
    );
    let mut client_artifacts = BTreeMap::new();
    client_artifacts.insert("daemon".to_string(), mock_rmcp_client_artifact("daemon"));

    let provider = RecordingProvider {
        compiled_parts: Arc::clone(&compiled_parts),
        part_artifacts,
        client_artifacts,
    };
    let files = emit_crate(&ir, &analyzed, &provider).expect("emit_crate should succeed");

    // Served provider IS compiled and emits both daemon.rs and daemon/client.rs.
    assert_eq!(*compiled_parts.lock().unwrap(), vec!["daemon".to_string()]);
    assert!(files.contains_key("src/daemon.rs"));
    assert!(files.contains_key("src/daemon/client.rs"));
    assert!(files.contains_key("src/cli.rs"));

    let main_rs = &files["src/main.rs"];
    assert!(main_rs.contains("mod daemon;"), "main.rs={main_rs}");
    assert!(main_rs.contains("mod cli;"), "main.rs={main_rs}");
    assert!(
        main_rs.contains("#[path = \"daemon/client.rs\"]\nmod daemon_client;"),
        "main.rs={main_rs}"
    );
    assert!(main_rs.contains("cli::run_from(&args)"), "main.rs={main_rs}");

    let cli_rs = &files["src/cli.rs"];
    assert!(
        cli_rs.contains("crate::daemon_client::ping(val_msg, val_verbose)"),
        "cli.rs={cli_rs}"
    );

    let cargo_toml = &files["Cargo.toml"];
    assert!(
        cargo_toml.contains(
            r#"rmcp = { version = "=3.10.0", features = ["client", "server", "transport-streamable-http-client", "transport-streamable-http-server"] }"#
        ),
        "Cargo.toml={cargo_toml}"
    );
}

#[test]
fn client_only_and_served_main_rs_compile_cleanly_under_rustc_deny_warnings() {
    let dir = TempDir::new("rustc_clean");
    dir.write("other/srv.rbst", REMOTE_MCP_SRC);
    dir.write("app/worker_srv.rbst", WORKER_MCP_SRC);
    let compose_src = r#"
compose :worker do
  part :remote_srv, "../other/srv.rbst", dsl: :mcp
  part :worker, "worker_srv.rbst", dsl: :mcp
  output :binary do
    serve :worker
    connect :worker, to: :remote_srv, over: :mcp
  end
end
"#;
    let compose_path = dir.path_str("app/compose.rbst");
    let (ir, analyzed) = compile(&compose_path, compose_src).expect("compose should analyze");

    let mut part_artifacts = BTreeMap::new();
    part_artifacts.insert(
        "worker".to_string(),
        PartArtifact::new(
            "pub fn run() -> std::process::ExitCode {\n    let _ = crate::remote_srv_client::ping();\n    std::process::ExitCode::SUCCESS\n}\n"
                .to_string(),
        ),
    );
    let mut client_artifacts = BTreeMap::new();
    client_artifacts.insert(
        "remote_srv".to_string(),
        McpClientArtifact {
            source: "pub fn ping() -> &'static str { \"pong\" }\n".to_string(),
            default_addr: None,
            deps: BTreeMap::new(),
        },
    );

    let provider = RecordingProvider {
        compiled_parts: Arc::new(Mutex::new(Vec::new())),
        part_artifacts,
        client_artifacts,
    };
    let files = emit_crate(&ir, &analyzed, &provider).expect("emit_crate should succeed");
    assert!(!files.contains_key("src/remote_srv.rs"));

    for rel in ["src/main.rs", "src/worker.rs", "src/remote_srv/client.rs"] {
        dir.write(rel, &files[rel]);
    }
    let out_bin = dir.path.join("worker_bin");
    let status = Command::new("rustc")
        .arg("--edition")
        .arg("2021")
        .arg("-D")
        .arg("warnings")
        .arg(dir.path.join("src/main.rs"))
        .arg("-o")
        .arg(&out_bin)
        .output()
        .expect("invoke rustc");
    assert!(
        status.status.success(),
        "rustc -D warnings failed on client-only compose:\n{}",
        String::from_utf8_lossy(&status.stderr)
    );
}

#[test]
fn on_disk_cli_rbst_merges_version_and_static_commands_with_mcp_subcommands_cleanly() {
    let dir = TempDir::new("cli_rbst_mcp");
    dir.write("app/srv.rbst", REMOTE_MCP_SRC);
    dir.write(
        "app/cli.rbst",
        r#"
cli "combo-app", version: "1.2.3", about: "Combined server and CLI" do
  args :NoArgs do
  end

  command :version, args: :NoArgs, about: "Print tool version" do
    run do
      "combo-app 1.2.3"
    end
  end
end
"#,
    );
    let compose_src = r#"
compose "combo-app" do
  part :daemon, "srv.rbst", dsl: :mcp
  part :cli, dsl: :cli
  output :binary do
    serve :daemon
    connect :cli, to: :daemon, over: :mcp
    entry :cli
  end
end
"#;
    let compose_path = dir.path_str("app/compose.rbst");
    let (ir, analyzed) = compile(&compose_path, compose_src).expect("compose should analyze");

    let mut part_artifacts = BTreeMap::new();
    part_artifacts.insert(
        "daemon".to_string(),
        PartArtifact::new("pub fn run() -> std::process::ExitCode { std::process::ExitCode::SUCCESS }\n".to_string()),
    );
    let mut client_artifacts = BTreeMap::new();
    client_artifacts.insert(
        "daemon".to_string(),
        McpClientArtifact {
            source: "pub fn set_addr(_: Option<String>) {}\npub async fn ping(_msg: String, _verbose: Option<bool>) -> Result<String, String> { Ok(\"ok\".to_string()) }\n".to_string(),
            default_addr: None,
            deps: BTreeMap::new(),
        },
    );
    let provider = RecordingProvider {
        compiled_parts: Arc::new(Mutex::new(Vec::new())),
        part_artifacts,
        client_artifacts,
    };
    let files = emit_crate(&ir, &analyzed, &provider).expect("emit_crate should succeed");
    let cli_rs = &files["src/cli.rs"];
    assert!(cli_rs.contains(r#"combo-app 1.2.3"#), "cli.rs={cli_rs}");
    assert!(cli_rs.contains(r#""version" =>"#), "cli.rs={cli_rs}");
    assert!(cli_rs.contains(r#""ping" => cmd_ping(cmd_args),"#), "cli.rs={cli_rs}");
    assert!(cli_rs.contains(r#"matches!(rest[0], "--version" | "-V")"#), "cli.rs={cli_rs}");
}

#[test]
fn on_disk_cli_rbst_fails_closed_on_non_literal_run_and_command_collisions() {
    let cases: &[(&str, &str, &str)] = &[
        (
            "non_literal_run",
            r##"
cli "combo-app", version: "0.1.0" do
  args :NoArgs do
  end
  command :info, args: :NoArgs do
    run do
      x = 1 + 2
      "#{x}"
    end
  end
end
"##,
            "E-COMPOSE-MCP-CLI-UNSUPPORTED",
        ),
        (
            "dup_local",
            r#"
cli "combo-app", version: "0.1.0" do
  args :NoArgs do
  end
  command :version, args: :NoArgs do
    run do
      "0.1.0"
    end
  end
  command :version, args: :NoArgs do
    run do
      "0.1.0"
    end
  end
end
"#,
            "E-COMPOSE-CMD-CLASH",
        ),
        (
            "mcp_clash",
            r#"
cli "combo-app", version: "0.1.0" do
  args :NoArgs do
  end
  command :ping, args: :NoArgs do
    run do
      "local ping"
    end
  end
end
"#,
            "E-COMPOSE-OPERATION-CLASH",
        ),
        (
            "serve_clash",
            r#"
cli "combo-app", version: "0.1.0" do
  args :NoArgs do
  end
  command :serve, args: :NoArgs do
    run do
      "local serve"
    end
  end
end
"#,
            "E-COMPOSE-CMD-CLASH",
        ),
    ];

    let compose_src = r#"
compose "combo-app" do
  part :daemon, "srv.rbst", dsl: :mcp
  part :cli, dsl: :cli
  output :binary do
    serve :daemon
    connect :cli, to: :daemon, over: :mcp
    entry :cli
  end
end
"#;
    for (tag, cli_src, want_code) in cases {
        let dir = TempDir::new(&format!("cli_err_{tag}"));
        dir.write("app/srv.rbst", REMOTE_MCP_SRC);
        dir.write("app/cli.rbst", cli_src);
        let compose_path = dir.path_str("app/compose.rbst");
        let provider = RecordingProvider {
            compiled_parts: Arc::new(Mutex::new(Vec::new())),
            part_artifacts: BTreeMap::new(),
            client_artifacts: BTreeMap::new(),
        };
        let err = compile(&compose_path, compose_src)
            .and_then(|(ir, analyzed)| emit_crate(&ir, &analyzed, &provider))
            .expect_err(&format!("case {tag} should fail closed"));
        let msg = err.to_string();
        assert!(msg.contains(want_code), "case {tag}: expected {want_code}, got: {msg}");
    }
}

#[test]
fn tui_consumer_receives_resolved_mcp_links_and_merges_tokio_features() {
    let dir = TempDir::new("tui_mcp_links");
    let backend_src = r#"
mcp "backend_srv", version: "0.1.0" do
  setting :port, env: "BACKEND_PORT", type: :i64, default: 7400
  params :PingParams do
    field :msg, :string
  end
  params :NoParams do
  end
  tool :ping, params: :PingParams do
  end
  tool :reload, params: :NoParams do
  end
  transport :http, port: setting(:port)
end
"#;
    let worker_src = r#"
mcp "worker_srv", version: "0.1.0" do
  setting :port, env: "WORKER_PORT", type: :i64, default: 7401
  params :NoParams do
  end
  tool :reload, params: :NoParams do
  end
  transport :http, port: setting(:port)
end
"#;
    let tui_src = r#"
tui "app", backend: :crossterm do
  state do
    field :msg, :string, default: ""
  end
  view :Main do
    text @msg
  end
  root :Main
end
"#;
    let compose_src = r#"
compose :dash_app do
  part :backend, dsl: :mcp
  part :worker, dsl: :mcp
  part :app, dsl: :tui
  output :binary do
    entry :app
    connect :app, to: [:backend, :worker], over: :mcp do
      resolve :reload, from: :backend, hide: true
    end
  end
end
"#;
    dir.write("ws/backend.rbst", backend_src);
    dir.write("ws/worker.rbst", worker_src);
    dir.write("ws/app.rbst", tui_src);
    let compose_path = dir.path_str("ws/compose.rbst");

    struct LinkRecordingProvider {
        received_links: Arc<Mutex<Vec<(String, Vec<String>)>>>,
        compiled_parts: Arc<Mutex<Vec<String>>>,
    }

    impl PartProvider for LinkRecordingProvider {
        fn compile_part(
            &self,
            _part: &PartSpec,
            _resolved_path: &str,
            _source: &str,
        ) -> Result<Option<PartArtifact>, CompileError> {
            Ok(None)
        }

        fn compile_part_with_links(
            &self,
            part: &PartSpec,
            _resolved_path: &str,
            _source: &str,
            links: &[r2r_compose::AnalyzedLink],
        ) -> Result<Option<PartArtifact>, CompileError> {
            self.compiled_parts.lock().unwrap().push(part.name.clone());
            let mut rec = self.received_links.lock().unwrap();
            for l in links {
                let ops: Vec<String> = l
                    .operations
                    .iter()
                    .map(|o| o.effective_name.clone())
                    .collect();
                rec.push((l.provider.clone(), ops));
            }
            let mut art = PartArtifact::new(
                "pub fn run() -> std::process::ExitCode { std::process::ExitCode::SUCCESS }\n",
            );
            art.deps.insert(
                "tokio".to_string(),
                r#"{ version = "1", features = ["rt-multi-thread", "sync"] }"#.to_string(),
            );
            Ok(Some(art))
        }

        fn compile_mcp_client(
            &self,
            provider_part: &PartSpec,
            _resolved_path: &str,
            _source: &str,
            _bin_name: &str,
        ) -> Result<Option<McpClientArtifact>, CompileError> {
            let mut deps = BTreeMap::new();
            deps.insert(
                "tokio".to_string(),
                r#"{ version = "1", features = ["full"] }"#.to_string(),
            );
            Ok(Some(McpClientArtifact {
                source: format!("// mock client for {}\n", provider_part.name),
                default_addr: None,
                deps,
            }))
        }
    }

    let provider = LinkRecordingProvider {
        received_links: Arc::new(Mutex::new(Vec::new())),
        compiled_parts: Arc::new(Mutex::new(Vec::new())),
    };
    let (ir, analyzed) = compile(&compose_path, compose_src).expect("compile compose");
    let files = emit_crate(&ir, &analyzed, &provider).expect("emit crate");

    assert_eq!(provider.compiled_parts.lock().unwrap().as_slice(), &["app"]);
    let links = provider.received_links.lock().unwrap();
    assert_eq!(links.len(), 2);
    assert_eq!(links[0], ("backend".to_string(), vec!["ping".to_string()]));
    assert_eq!(links[1], ("worker".to_string(), vec!["reload".to_string()]));

    assert!(files.contains_key("src/app.rs"));
    assert!(files.contains_key("src/backend/client.rs"));
    assert!(files.contains_key("src/worker/client.rs"));
    assert!(!files.contains_key("src/backend.rs"));
    assert!(!files.contains_key("src/worker.rs"));

    let main_rs = &files["src/main.rs"];
    assert!(main_rs.contains("mod app;"));
    assert!(main_rs.contains("mod backend_client;"));
    assert!(main_rs.contains("mod worker_client;"));
    assert!(main_rs.contains("app::run()"));

    let cargo_toml = &files["Cargo.toml"];
    assert!(
        cargo_toml.contains(r#"tokio = { version = "1", features = ["full", "rt-multi-thread", "sync"] }"#),
        "expected merged tokio features in Cargo.toml:\n{cargo_toml}"
    );
}
