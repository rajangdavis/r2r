use r2r_core::invariants::{CompilePolicy, FipsStrictPass, InvariantPass, PqcStrictPass};
use r2r_core::reflect::{Effect, ResourceBudget};
use r2r_core::{Domain, Profiler};
use r2r_rmcp::ir::{TlsProfile, TransportSpec};
use r2r_rmcp::schema::{params_json_schema, JSON_SCHEMA_2020_12};
use r2r_rmcp::{compile, emit_files, RmcpDomain};
use std::path::PathBuf;

fn fixture_example(name: &str) -> String {
    let p = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../test/fixtures/rmcp_dsl/examples")
        .join(name);
    std::fs::read_to_string(&p)
        .unwrap_or_else(|e| panic!("read vendored rmcp_dsl fixture {}: {e}", p.display()))
}

#[test]
fn domain_metadata_and_basic_add_server() {
    let domain = RmcpDomain;
    assert_eq!(domain.root_keyword(), "mcp");
    assert_eq!(domain.domain(), "ai");
    assert_eq!(domain.name(), "r2r-rmcp");

    let src = r##"
mcp "calculator", version: "0.1.0", description: "Basic calc" do
  params :CalcParams do
    field :a, :i32, description: "First operand", min: -1000, max: 1000
    field :b, :i32, description: "Second operand"
  end

  tool :add, params: :CalcParams, description: "Add two integers", read_only: true, idempotent: true do
    body do |a, b|
      (a + b).to_s
    end
  end

  transport :stdio
end
"##;

    let mut profiler = Profiler::new("test.rbst", 0);
    let (table, files) = domain
        .compile_emit("calc.rbst", src, &mut profiler)
        .expect("compile_emit should succeed");

    assert_eq!(table.compiler, "r2r-rmcp");
    assert_eq!(table.domain, "ai");
    assert_eq!(table.unit_name, "calculator");
    assert_eq!(table.types.len(), 1);
    assert_eq!(table.entrypoints.len(), 1);
    assert_eq!(table.entrypoints[0].name, "add");
    assert_eq!(table.entrypoints[0].kind, "tool");
    assert!(!table.schema_fp.is_empty());

    assert!(files.contains_key("Cargo.toml"));
    assert!(files.contains_key("src/main.rs"));
    assert!(files.contains_key("src/types.rs"));
    assert!(files.contains_key("src/schema.rs"));
    assert!(!files.contains_key("src/tls.rs"));
    assert!(!files["Cargo.toml"].contains("rustls"));
    assert!(!files["Cargo.toml"].contains("aws-lc-rs"));
}

#[test]
fn real_rmcp_dsl_examples_compile_and_emit() {
    let domain = RmcpDomain;
    let names = [
        "add.rbst",
        "arith.rbst",
        "httpkit.rbst",
        "jsonkit.rbst",
        "configkit.rbst",
        "guide.rbst",
        "elicitation.rbst",
        "bindings.rbst",
    ];
    for name in names {
        let src = fixture_example(name);
        let mut profiler = Profiler::new("test.rbst", 0);
        let (table, files) = domain
            .compile_emit(name, &src, &mut profiler)
            .unwrap_or_else(|e| panic!("fixture {name} failed to compile: {e}"));
        assert_eq!(table.compiler, "r2r-rmcp", "fixture {name}");
        assert!(files.contains_key("Cargo.toml"), "fixture {name}");
        assert!(files.contains_key("src/main.rs"), "fixture {name}");
        if name == "elicitation.rbst" {
            assert!(
                table.entrypoints[0].effects.contains(&Effect::Elicit),
                "elicitation.rbst must infer Effect::Elicit"
            );
            assert!(table.entrypoints[0].uses_async);
        }
    }
}

#[test]
fn gh_mcp_shaped_server_compiles_with_settings_resources_and_elicit() {
    let src = r##"
mcp "gh_http",
    version: "0.1.0",
    title: "GitHub CLI (HTTP Gated Writes)",
    description: "Zero-trust GitHub MCP server",
    instructions: "Read gh://guide first." do
  rust_crate "serde_json", "1"
  rust_file "rust/policy.rs", as: :policy
  use_dsl "dsl/common.rbst"

  setting :mcp_token, env: "GH_MCP_TOKEN", secret: true, description: "Bearer token"
  setting :http_port, env: "GH_MCP_PORT", default: 8790, type: :i64

  params :MergeParams do
    field :repo, :string, min_length: 3, pattern: "^[a-z0-9_-]+/[a-z0-9_.-]+$"
    field :pr, :i64, min: 1
    field :method, :string, optional: true, default: "squash", enum: ["merge", "squash", "rebase"]
  end

  resource :guide, uri: "gh://guide", description: "Policy guide", mime_type: "text/markdown" do
    body do
      "# gh MCP Guide"
    end
  end

  tool :pr_merge, params: :MergeParams, description: "Merge PR after elicit", destructive: true, open_world: true do
    body do |repo, pr, method|
      confirm = elicit("Confirm merge?", schema: { "type" => "object" })
      confirm.action
    end
  end

  transport :http, port: setting(:http_port), bind: "127.0.0.1", auth_setting: :mcp_token,
            allowed_hosts: ["127.0.0.1", "localhost"]
end
"##;

    let ir = compile("gh_http.rbst", src).expect("gh_mcp-shaped server should compile");
    assert_eq!(ir.name, "gh_http");
    assert_eq!(ir.envs.len(), 2);
    assert!(ir.envs[0].secret);
    assert_eq!(ir.rust_files.len(), 1);
    assert_eq!(ir.use_dsls.len(), 1);
    assert_eq!(ir.resources.len(), 1);
    assert_eq!(ir.resources[0].uri, "gh://guide");
    assert_eq!(ir.tools.len(), 1);
    assert!(ir.tools[0].effects.contains(&Effect::Elicit));
    assert_eq!(ir.tools[0].annotations.destructive, Some(true));
    assert!(matches!(
        ir.transport,
        TransportSpec::Http {
            port_setting: Some(_),
            tls_profile: TlsProfile::None,
            ..
        }
    ));

    let schema = params_json_schema(&ir.params[0], &ir);
    assert_eq!(schema["$schema"], JSON_SCHEMA_2020_12);
    assert_eq!(schema["additionalProperties"], false);
    assert_eq!(schema["properties"]["pr"]["minimum"], 1);
    assert_eq!(schema["properties"]["repo"]["minLength"], 3);
    assert_eq!(schema["properties"]["method"]["default"], "squash");
}

#[test]
fn lang2_enum_newtype_effects_and_budget_reflect_and_emit() {
    let src = r##"
mcp "lang2_srv", version: "0.2.0" do
  budget max_binary_kb: 4096, max_rss_mb: 32, max_p99_ms: 15

  enum :Status do
    variant :Pending
    variant :Failed, code: :i32, reason: :string
  end

  newtype :Port, :i64, min: 1, max: 65535

  params :PingParams do
    field :host, :string, min_length: 1
  end

  tool :ping, params: :PingParams, description: "Ping host", effects: %i[net fallible] do
    body do |host|
      fetch(host)
    end
  end

  transport :stdio
end
"##;

    let mut profiler = Profiler::new("test.rbst", 0);
    let (table, files) = RmcpDomain
        .compile_emit("lang2.rbst", src, &mut profiler)
        .expect("Lang-2 MCP spec should compile");

    assert_eq!(
        table.resource_budget,
        Some(ResourceBudget {
            max_binary_kb: Some(4096),
            max_rss_mb: Some(32),
            max_p99_ms: Some(15),
            ..Default::default()
        })
    );
    assert!(table.types.iter().any(|t| t.name == "Status" && t.kind == "enum"));
    assert!(table.types.iter().any(|t| t.name == "Port" && t.kind == "newtype"));
    assert!(table.entrypoints[0].effects.contains(&Effect::Net));
    assert!(table.entrypoints[0].effects.contains(&Effect::Fallible));
    assert_eq!(
        table.entrypoints[0].declared_effects,
        Some(vec![Effect::Fallible, Effect::Net])
    );
    assert!(files["src/types.rs"].contains("pub enum Status"));
    assert!(files["src/types.rs"].contains("pub struct Port"));
}

#[test]
fn d10_tls_opt_in_matrix_plain_fips_pqc_and_both() {
    let make_src = |sets: &str, transport: &str| {
        format!(
            r##"
mcp "tls_srv", version: "0.1.0" do
  {sets}
  params :Echo do
    field :text, :string
  end
  tool :echo, params: :Echo, description: "Echo" do
    body do |text|
      text
    end
  end
  {transport}
end
"##
        )
    };

    // 1. Plain HTTP: no forced TLS crates or tls.rs
    let mut p = Profiler::new("test.rbst", 0);
    let (_, plain_files) = RmcpDomain
        .compile_emit("plain.rbst", &make_src("", "transport :http, port: 18765"), &mut p)
        .unwrap();
    assert!(!plain_files.contains_key("src/tls.rs"));
    assert!(!plain_files["Cargo.toml"].contains("rustls"));
    assert!(!plain_files["Cargo.toml"].contains("aws-lc-rs"));

    // 2. HTTP + FIPS strict: emits src/tls.rs + aws-lc-rs fips, passes FipsStrictPass
    let (fips_table, fips_files) = RmcpDomain
        .compile_emit(
            "fips.rbst",
            &make_src("set :fips, :strict", "transport :http, port: 18765"),
            &mut p,
        )
        .unwrap();
    assert!(fips_files.contains_key("src/tls.rs"));
    assert!(fips_files["Cargo.toml"].contains(r#"features = ["fips"]"#));
    assert!(fips_files["src/tls.rs"].contains("aws_lc_rs::default_provider()"));
    FipsStrictPass
        .check(
            &fips_table,
            &fips_files,
            &CompilePolicy {
                fips_strict: true,
                ..CompilePolicy::default()
            },
        )
        .expect("FIPS HTTP emission must pass FipsStrictPass");

    // 3. HTTP + PQC strict: emits src/tls.rs with X25519MLKEM768 + TLS13, passes PqcStrictPass
    let (pqc_table, pqc_files) = RmcpDomain
        .compile_emit(
            "pqc.rbst",
            &make_src("set :pqc, :strict", "transport :http, port: 18765"),
            &mut p,
        )
        .unwrap();
    assert!(pqc_files.contains_key("src/tls.rs"));
    assert!(pqc_files["src/tls.rs"].contains("X25519MLKEM768"));
    assert!(pqc_files["src/tls.rs"].contains("TLS13"));
    assert!(!pqc_files["Cargo.toml"].contains(r#""fips""#));
    PqcStrictPass
        .check(
            &pqc_table,
            &pqc_files,
            &CompilePolicy {
                pqc_strict: true,
                ..CompilePolicy::default()
            },
        )
        .expect("PQC HTTP emission must pass PqcStrictPass");

    // 4. HTTP + FIPS + PQC strict: passes BOTH FipsStrictPass and PqcStrictPass
    let (both_table, both_files) = RmcpDomain
        .compile_emit(
            "both.rbst",
            &make_src(
                "set :fips, :strict
  set :pqc, :strict",
                "transport :http, port: 18765",
            ),
            &mut p,
        )
        .unwrap();
    assert!(both_files.contains_key("src/tls.rs"));
    assert!(both_files["Cargo.toml"].contains(r#"features = ["fips"]"#));
    assert!(both_files["src/tls.rs"].contains("P384MLKEM1024"));
    let dual_policy = CompilePolicy {
        fips_strict: true,
        pqc_strict: true,
        ..CompilePolicy::default()
    };
    FipsStrictPass
        .check(&both_table, &both_files, &dual_policy)
        .expect("FIPS+PQC HTTP emission must pass FipsStrictPass");
    PqcStrictPass
        .check(&both_table, &both_files, &dual_policy)
        .expect("FIPS+PQC HTTP emission must pass PqcStrictPass");

    // 5. Stdio + FIPS strict: no src/tls.rs emitted
    let stdio_ir = compile(
        "stdio_fips.rbst",
        &make_src("set :fips, :strict", "transport :stdio"),
    )
    .unwrap();
    let stdio_files = emit_files(&stdio_ir);
    assert!(!stdio_files.contains_key("src/tls.rs"));
}

#[test]
fn refuses_duplicate_tool_unknown_params_pure_dsl_escape_and_bad_transport() {
    let dup_tool = r##"
mcp "dup", version: "0.1.0" do
  tool :ping, description: "First" do
    body do
      "a"
    end
  end
  tool :ping, description: "Second" do
    body do
      "b"
    end
  end
end
"##;
    let err = RmcpDomain.check("dup.rbst", dup_tool).unwrap_err();
    assert!(err.to_string().contains("duplicate tool"), "got: {err}");

    let bad_params = r##"
mcp "badp", version: "0.1.0" do
  params :CalcParams do
    field :a, :i32
  end
  tool :add, params: :CalcParam, description: "Typo" do
    body do |a|
      a.to_s
    end
  end
end
"##;
    let err = RmcpDomain.check("badp.rbst", bad_params).unwrap_err();
    assert!(err.to_string().contains("unknown params type"), "got: {err}");
    assert!(err.suggestions.iter().any(|s| s == "CalcParams"));

    let pure_escape = r##"
mcp "pure", version: "0.1.0" do
  set :rust, :none
  rust_item "fn secret_escape() {}"
  transport :stdio
end
"##;
    let err = RmcpDomain.check("pure.rbst", pure_escape).unwrap_err();
    assert!(err.to_string().contains("pure-DSL mode"), "got: {err}");

    let bad_transport = r##"
mcp "badt", version: "0.1.0" do
  transport :websocket
end
"##;
    let err = RmcpDomain.check("badt.rbst", bad_transport).unwrap_err();
    assert!(err.to_string().contains("unsupported transport"), "got: {err}");
}

#[test]
fn recursive_use_dsl_fragments_cycle_missing_and_traversal_refusals() {
    let base = std::env::temp_dir().join(format!("r2r_rmcp_frags_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    std::fs::create_dir_all(base.join("dsl/nested")).unwrap();
    std::fs::create_dir_all(base.join("rust")).unwrap();

    std::fs::write(
        base.join("rust/policy.rs"),
        "pub fn repo_allowed(_a: &str, _r: &str) -> bool { true }\n",
    )
    .unwrap();
    std::fs::write(
        base.join("dsl/nested/leaf.rbst"),
        r##"
fragment dsl: :mcp do
  rust_fn :repo_allowed, args: [:string, :string], returns: :bool, from: :policy
  setting :allow_repos, env: "DEMO_ALLOW_REPOS", default: "org/*"
  helper :enforce_repo, args: [:string, :string], returns: :string do |allow, repo|
    raise "blocked: #{repo}" unless rust(:repo_allowed, allow, repo)
    repo
  end
end
"##,
    )
    .unwrap();
    std::fs::write(
        base.join("dsl/mid.rbst"),
        r##"
fragment dsl: :mcp do
  use_dsl "dsl/nested/leaf.rbst"
  params :CheckParams do
    field :repo, :string, min_length: 1
    field :flags, :bool_list, optional: true
    field :tags, :string_list, default: []
    field :ids, :i64_list, optional: true
    field :scores, :f64_list, optional: true
  end
  tool :check_repo, params: :CheckParams, description: "Check repo", read_only: true do
    body do |repo, flags, tags, ids, scores|
      enforce_repo(setting(:allow_repos), repo)
    end
  end
end
"##,
    )
    .unwrap();
    let main_path = base.join("server.rbst");
    let main_src = r##"
mcp "frag_demo", version: "0.1.0" do
  rust_crate "serde_json", "1", features: ["raw_value"]
  rust_file "rust/policy.rs", as: :policy
  use_dsl "dsl/mid.rbst"
  transport :stdio
end
"##;
    std::fs::write(&main_path, main_src).unwrap();

    let ir = compile(&main_path.to_string_lossy(), main_src).expect("nested fragments compile");
    assert_eq!(ir.use_dsls, vec!["dsl/mid.rbst", "dsl/nested/leaf.rbst"]);
    assert_eq!(ir.rust_files.len(), 1);
    assert!(ir.rust_files[0]
        .source
        .as_deref()
        .is_some_and(|s| s.contains("pub fn repo_allowed")));
    assert_eq!(ir.crates[0].features, vec!["raw_value"]);
    assert_eq!(ir.externs[0].from_module.as_deref(), Some("policy"));
    assert_eq!(ir.helpers.len(), 1);
    assert!(ir.helpers[0].body.rust_code.contains("policy::repo_allowed("));
    assert_eq!(ir.tools.len(), 1);
    assert!(ir.tools[0]
        .body
        .rust_code
        .contains("helper_enforce_repo(&*settings().allow_repos.clone(), &*repo)?"));

    // Cycle refusal: E-RMCP-FRAGMENT-CYCLE
    std::fs::write(
        base.join("dsl/a.rbst"),
        "fragment dsl: :mcp do\n  use_dsl \"dsl/b.rbst\"\nend\n",
    )
    .unwrap();
    std::fs::write(
        base.join("dsl/b.rbst"),
        "fragment dsl: :mcp do\n  use_dsl \"dsl/a.rbst\"\nend\n",
    )
    .unwrap();
    let cyc_path = base.join("cycle.rbst");
    let cyc_src = "mcp \"cyc\", version: \"0.1.0\" do\n  use_dsl \"dsl/a.rbst\"\nend\n";
    std::fs::write(&cyc_path, cyc_src).unwrap();
    let cyc_err = compile(&cyc_path.to_string_lossy(), cyc_src).unwrap_err();
    assert!(
        cyc_err.to_string().contains("E-RMCP-FRAGMENT-CYCLE"),
        "expected cycle code, got: {cyc_err}"
    );

    // Missing fragment refusal: E-RMCP-FRAGMENT-IO
    let miss_path = base.join("missing.rbst");
    let miss_src = "mcp \"miss\", version: \"0.1.0\" do\n  use_dsl \"dsl/nope.rbst\"\nend\n";
    std::fs::write(&miss_path, miss_src).unwrap();
    let miss_err = compile(&miss_path.to_string_lossy(), miss_src).unwrap_err();
    assert!(
        miss_err.to_string().contains("E-RMCP-FRAGMENT-IO"),
        "expected missing fragment code, got: {miss_err}"
    );

    // Traversal refusal for use_dsl and rust_file
    let trav_err = compile(
        &miss_path.to_string_lossy(),
        "mcp \"trav\", version: \"0.1.0\" do\n  use_dsl \"../escape.rbst\"\nend\n",
    )
    .unwrap_err();
    assert!(trav_err.to_string().contains("must not escape project root"));

    let rf_miss_err = compile(
        &miss_path.to_string_lossy(),
        "mcp \"rf\", version: \"0.1.0\" do\n  rust_file \"rust/missing.rs\", as: :m\nend\n",
    )
    .unwrap_err();
    assert!(rf_miss_err.to_string().contains("E-RMCP-RUST-FILE"));

    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn native_use_bindings_parser_and_lowering() {
    let base = std::env::temp_dir().join(format!("r2r_rmcp_bind_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    std::fs::create_dir_all(base.join("bindings")).unwrap();

    std::fs::write(
        base.join("bindings/kv_store.rb"),
        r##"
module KvStore
  extend T::Sig
  extend RmcpDsl::BindingDsl

  crate "demo-kv", path: "../demo-kv", features: ["sync"]
  crate "serde_json", "1"

  rust "kv::get(&key)"
  sig { params(key: String).returns(T.nilable(String)) }
  def self.get(key) = raise(NotImplementedError, "stub")

  rust "kv::watch(since).await", async: true
  sig { params(since: I64).returns(String) }
  def self.watch(since) = raise(NotImplementedError, "stub")

  rust "kv::put_many(&keys, &vals)"
  sig { params(keys: T::Array[String], vals: T::Array[I64]).returns(T::Boolean) }
  def self.put_many(keys, vals) = raise(NotImplementedError, "stub")
end
"##,
    )
    .unwrap();

    let spec_path = base.join("kv.rbst");
    let spec_src = r##"
mcp "kv_srv", version: "0.1.0" do
  use_bindings :kv_store

  params :GetParams do
    field :key, :string
  end

  params :WatchParams do
    field :since, :i64, default: 0
  end

  tool :get, params: :GetParams, description: "Get value", read_only: true do
    body do |key|
      KvStore.get(key) || raise("missing key: #{key}")
    end
  end

  tool :watch, params: :WatchParams, description: "Watch changes", read_only: true do
    body do |since|
      KvStore.watch(since)
    end
  end

  transport :stdio
end
"##;
    std::fs::write(&spec_path, spec_src).unwrap();

    let ir = compile(&spec_path.to_string_lossy(), spec_src).expect("binding server compiles");
    assert_eq!(ir.bindings_specs.len(), 1);
    let bs = &ir.bindings_specs[0];
    assert_eq!(bs.module_name, "KvStore");
    assert_eq!(bs.fns.len(), 3);
    assert!(bs.fns[1].is_async);
    assert!(ir
        .crates
        .iter()
        .any(|c| c.name == "demo-kv" && c.path.as_deref() == Some("../demo-kv") && c.features == vec!["sync"]));
    assert!(ir.tools[0].body.rust_code.contains("binding_kv_store_get(&*key)"));
    assert!(ir.tools[0].body.fallible);
    assert!(ir.tools[1].body.uses_async);
    assert!(ir.tools[1].body.rust_code.contains("binding_kv_store_watch(since).await"));

    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn real_app_body_idioms_tasks_templates_prompts_elicit_and_progress() {
    let src = r##"
mcp "ops_srv", version: "0.1.0", title: "Ops MCP" do
  rust_fn :poll_status, args: [:string, :i64], returns: :string, from: :runner, async: true
  rust_fn :is_done, args: [:string], returns: :bool, from: :runner
  rust_fn :read_blob, args: [:string, :i64, :i64], returns: :string?, from: :store
  rust_fn :confirm_ok, args: [:string, :string, :string], returns: :bool, from: :policy

  setting :api_token, env: "OPS_TOKEN", secret: true
  setting :http_port, env: "OPS_PORT", default: 8790, type: :i64

  helper :checked, args: [:string], returns: :string do |out|
    raise out if out.start_with?("error:")
    out
  end

  params :BlobParams do
    field :id, :string
    field :offset, :string, optional: true
    field :limit, :string, optional: true
  end

  resource :blob,
           uri: "ops://blobs/{id}{?offset,limit}",
           params: :BlobParams,
           title: "Blob slice",
           mime_type: "text/plain",
           audience: ["assistant"] do
    body do |id, offset, limit|
      off = (offset || "0").to_i
      lim = (limit || "100").to_i
      rust(:read_blob, id, off, lim) || raise("not found: #{id}")
    end
  end

  resource :guide, uri: "ops://guide", mime_type: "text/markdown" do
    body do
      <<~MD
        # Ops Guide
        Ready.
      MD
    end
  end

  params :TriageParams do
    field :repo, :string
    field :number, :string
  end

  prompt :triage, params: :TriageParams, title: "Triage" do
    body do |repo, number|
      "Inspect ##{number} in #{repo}"
    end
  end

  params :WatchParams do
    field :job_id, :i64, optional: true
    field :polls, :i64, default: 5
    field :items, :string_list, default: []
  end

  tool :watch_job,
       params: :WatchParams,
       description: "Watch job",
       read_only: true,
       task: true, task_ttl_ms: 600_000, task_poll_ms: 1000 do
    body do |job_id, polls, items|
      raise "bad item" if items.any? { |p| p.include?("\n") || !p.include?("=") }
      id = job_id || 0
      total = polls + 1
      (1..polls).each do |step|
        raise "cancelled" if cancelled?
        out = checked(rust(:poll_status, setting(:api_token), id))
        progress(step, total: total, message: "step #{step}/#{total}")
        return out if rust(:is_done, out)
      end
      items.join(",")
    end
  end

  params :DeleteParams do
    field :target, :string
  end

  tool :delete_target, params: :DeleteParams, description: "Delete", destructive: true do
    body do |target|
      expected = "delete #{target}"
      answer = elicit(
        "Type: #{expected}",
        schema: {
          "type" => "object",
          "properties" => { "confirm" => { "type" => "string" } },
          "required" => ["confirm"]
        }
      )
      raise "cancelled" unless rust(:confirm_ok, answer.action, answer.content.to_s, expected)
      "deleted #{target}"
    end
  end

  transport :http, port: setting(:http_port), bind: "127.0.0.1", auth_setting: :api_token,
            allowed_hosts: ["127.0.0.1", "localhost"]
end
"##;

    let ir = compile("ops_srv.rbst", src).expect("ops_srv compiles");
    assert!(ir.uses_elicit());
    assert!(ir.uses_tasks());
    assert!(matches!(
        ir.transport,
        TransportSpec::Http {
            bind: Some(ref b),
            port_setting: Some(ref ps),
            ..
        } if b == "127.0.0.1" && ps == "http_port"
    ));

    let blob = &ir.resources[0];
    assert!(blob.is_template);
    assert_eq!(blob.uri_vars, vec!["id", "offset", "limit"]);
    assert_eq!(blob.params.as_deref(), Some("BlobParams"));
    assert_eq!(blob.audience, vec!["assistant"]);
    assert!(blob.body.rust_code.contains("store::read_blob("));

    assert_eq!(ir.prompts.len(), 1);
    assert_eq!(ir.prompts[0].messages.len(), 1);

    let watch = &ir.tools[0];
    assert!(watch.task);
    assert_eq!(watch.task_ttl_ms, Some(600_000));
    assert_eq!(watch.task_poll_ms, Some(1000));
    assert!(watch.body.uses_async && watch.body.uses_context && watch.body.fallible);
    assert!(watch.body.rust_code.contains("__ctx.ct.is_cancelled()"));
    assert!(watch.body.rust_code.contains("mcp_progress(&__ctx,"));
    assert!(watch.body.rust_code.contains("runner::poll_status("));
    assert!(watch.body.rust_code.contains("return Ok(out)"));

    let del = &ir.tools[1];
    assert!(del.uses_elicit);
    assert!(del.body.rust_code.contains("elicit_call(&__ctx, &mut __elicit_idx,"));
    assert!(del.body.rust_code.contains("policy::confirm_ok("));
    assert!(del.body.rust_code.contains("serde_json::to_string(__v)"));
}
