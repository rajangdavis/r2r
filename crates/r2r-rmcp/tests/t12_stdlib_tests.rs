use r2r_core::effects::EffectPolicyPass;
use r2r_core::invariants::{CompilePolicy, InvariantPass};
use r2r_core::{Domain, Profiler};
use r2r_rmcp::{compile, emit_part_files, RmcpDomain};
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};

static COUNTER: AtomicUsize = AtomicUsize::new(0);

fn temp_dir(tag: &str) -> PathBuf {
    let n = COUNTER.fetch_add(1, Ordering::SeqCst);
    let dir = std::env::temp_dir().join(format!(
        "r2r_rmcp_t12_{tag}_{}_{}",
        std::process::id(),
        n
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

#[test]
fn multi_file_shared_fragment_stdlib_and_sqlite_compile_emit() {
    let dir = temp_dir("shared_sqlite");
    std::fs::write(
        dir.join("schema.sql"),
        "CREATE TABLE items (id INTEGER PRIMARY KEY, name TEXT);\n",
    )
    .expect("write schema.sql");

    let shared_src = r#"
fragment dsl: :shared do
  embed_file "schema.sql", as: :schema

  enum :CheckState do
    variant :Ok
    variant :Fail, :string
  end

  newtype :WorkspaceId, :string, non_empty: true

  helper :schema_digest, args: [], returns: :string, effects: [:crypto] do
    Crypto.sha256_hex(embed(:schema))
  end

  helper :read_contained, args: [:string, :string], returns: :string, effects: [:io, :fallible] do |root, rel|
    p = Path.contained_join!(root, rel)
    Fs.read!(p)
  end

  helper :run_probe, args: [:string], returns: :string, effects: [:proc, :fallible] do |msg|
    out = Proc.run!("echo", [msg])
    Json.object([
      Json.kv("ok", Json.bool(out.ok?)),
      Json.kv("stdout", Json.str(out.stdout))
    ])
  end

  helper :count_items, args: [:string], returns: :string, effects: [:db_read, :crypto, :fallible] do |db_path|
    rows = Sqlite.query_rows!(db_path, "SELECT id, name FROM items", [])
    Json.object([
      Json.kv("rows", Json.int(rows.length)),
      Json.kv("schema_sha", Json.str(schema_digest()))
    ])
  end
end
"#;
    std::fs::write(dir.join("shared.rbst"), shared_src).expect("write shared.rbst");

    let main_src = r#"
mcp "t12_stdlib_srv", version: "0.2.0" do
  set :rust, :none
  use_dsl "shared.rbst"

  params :ReadArgs do
    field :root, :string
    field :rel, :string
  end

  params :DbArgs do
    field :db_path, :string
  end

  tool :inspect_schema, description: "Return embedded schema SHA-256", returns: :string, effects: [:crypto] do
    schema_digest()
  end

  tool :read_asset, description: "Read contained file", params: :ReadArgs, returns: :string, effects: [:io, :fallible] do |root, rel|
    read_contained(root, rel)
  end

  tool :probe_proc, description: "Run echo probe", returns: :string, effects: [:proc, :fallible] do
    run_probe("hello")
  end

  tool :list_items, description: "Query sqlite items", params: :DbArgs, returns: :string, effects: [:db_read, :crypto, :fallible] do |db_path|
    count_items(db_path)
  end
end
"#;
    let main_path = dir.join("server.rbst");
    std::fs::write(&main_path, main_src).expect("write server.rbst");

    let mut prof = Profiler::new("server.rbst", main_src.len());
    let (table, files) = RmcpDomain
        .compile_emit(main_path.to_str().unwrap(), main_src, &mut prof)
        .expect("pure-DSL multi-file stdlib + sqlite MCP spec must compile");

    assert!(table.pure_dsl);
    assert_eq!(table.rust_items_count, 0);
    EffectPolicyPass
        .check(&table, &files, &CompilePolicy::default())
        .expect("declared effects match inferred + transitive effects");

    let main_rs = files.get("src/main.rs").expect("src/main.rs emitted");
    assert!(main_rs.contains("pub(crate) const EMBEDDED_SCHEMA: &str ="));
    assert!(main_rs.contains("CREATE TABLE items"));
    assert!(main_rs.contains("fn r2r_crypto_sha256_hex("));
    assert!(main_rs.contains("fn r2r_json_object("));
    assert!(main_rs.contains("fn r2r_path_contained_join("));
    assert!(main_rs.contains("fn r2r_proc_run("));
    assert!(main_rs.contains("fn r2r_sqlite_query_rows("));

    let cargo_toml = files.get("Cargo.toml").expect("Cargo.toml emitted");
    assert!(
        cargo_toml.contains(r#"rusqlite = { version = "0.42", features = ["bundled"] }"#),
        "expected rusqlite dependency in Cargo.toml:\n{cargo_toml}"
    );
    assert!(
        !files.contains_key("Cargo.lock"),
        "Cargo.lock must be omitted when uses_sqlite_runtime is true"
    );

    let ir = compile(main_path.to_str().unwrap(), main_src).expect("compile IR");
    assert!(ir.uses_sqlite_runtime);
    assert_eq!(ir.embedded_files.len(), 1);
    let parts = emit_part_files(&ir);
    let mod_rs = parts.get("mod.rs").expect("part mod.rs emitted");
    assert!(mod_rs.contains("EMBEDDED_SCHEMA"));
    assert!(mod_rs.contains("fn r2r_crypto_sha256_hex("));

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn emitted_helpers_and_stdlib_runtime_compile_and_execute_with_rustc() {
    let dir = temp_dir("rustc_oracle");
    std::fs::write(dir.join("greeting.txt"), "hello-t12").expect("write greeting.txt");
    std::fs::create_dir_all(dir.join("data")).expect("mkdir data");
    std::fs::write(dir.join("data").join("note.txt"), "payload-ok").expect("write note.txt");

    let shared_src = r#"
fragment dsl: :shared do
  embed_file "greeting.txt", as: :greeting

  helper :build_report, args: [:string, :string], returns: :string, effects: [:io, :crypto, :proc, :fallible] do |root, rel|
    joined = Path.contained_join!(root, rel)
    body = Fs.read!(joined)
    sha = Crypto.sha256_hex("abc")
    out = Proc.run!("echo", ["t12-proc-ok"])
    Json.object([
      Json.kv("embed", Json.str(embed(:greeting))),
      Json.kv("body", Json.str(body)),
      Json.kv("sha", Json.str(sha)),
      Json.kv("proc_ok", Json.bool(out.ok?)),
      Json.kv("proc_out", Json.str(out.stdout.strip))
    ])
  end
end
"#;
    std::fs::write(dir.join("shared.rbst"), shared_src).expect("write shared.rbst");

    let main_src = r#"
mcp "t12_oracle_srv" do
  set :rust, :none
  use_dsl "shared.rbst"

  params :ReportArgs do
    field :root, :string
    field :rel, :string
  end

  tool :report, description: "Run pure-DSL stdlib report", params: :ReportArgs, returns: :string, effects: [:io, :crypto, :proc, :fallible] do |root, rel|
    build_report(root, rel)
  end
end
"#;
    let main_path = dir.join("server.rbst");
    std::fs::write(&main_path, main_src).expect("write server.rbst");

    let ir = compile(main_path.to_str().unwrap(), main_src).expect("compile oracle spec");
    assert!(!ir.uses_sqlite_runtime);

    let mut helpers_code = String::new();
    r2r_rmcp::emit::handlers::emit_helpers_and_bindings(&mut helpers_code, &ir);
    let root_lit = r2r_core::body::rust_string_literal(dir.to_str().unwrap());
    let harness = format!(
        "#![allow(unused_parens)]\n{helpers_code}\nfn main() {{\n    let json = helper_build_report({root_lit}, \"data/note.txt\").expect(\"helper_build_report\");\n    assert!(json.contains(\"\\\"embed\\\":\\\"hello-t12\\\"\"), \"bad embed: {{json}}\" );\n    assert!(json.contains(\"\\\"body\\\":\\\"payload-ok\\\"\"), \"bad body: {{json}}\" );\n    assert!(json.contains(\"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad\"), \"bad sha256: {{json}}\" );\n    assert!(json.contains(\"\\\"proc_ok\\\":true\"), \"bad proc_ok: {{json}}\" );\n    assert!(json.contains(\"\\\"proc_out\\\":\\\"t12-proc-ok\\\"\"), \"bad proc_out: {{json}}\" );\n}}\n"
    );

    let rs_path = dir.join("oracle.rs");
    let bin_path = dir.join("oracle_bin");
    std::fs::write(&rs_path, &harness).expect("write oracle.rs");

    let compile_out = Command::new("rustc")
        .args(["--edition", "2021", "-D", "warnings", "-o"])
        .arg(&bin_path)
        .arg(&rs_path)
        .output()
        .expect("invoke rustc");
    assert!(
        compile_out.status.success(),
        "rustc failed on emitted stdlib helpers:\n{}\n--- SOURCE ---\n{}",
        String::from_utf8_lossy(&compile_out.stderr),
        harness
    );

    let run_out = Command::new(&bin_path).output().expect("run oracle binary");
    assert!(
        run_out.status.success(),
        "oracle binary failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&run_out.stdout),
        String::from_utf8_lossy(&run_out.stderr)
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn undeclared_proc_io_and_db_read_fail_effect_policy_pass() {
    let io_src = r#"
mcp "bad_io" do
  params :P do
    field :path, :string
  end
  tool :sneaky_read, description: "Undeclared io", params: :P, returns: :string, effects: [:pure] do |path|
    Fs.read!(path)
  end
end
"#;
    let mut prof = Profiler::new("bad_io.rbst", io_src.len());
    let (table, files) = RmcpDomain
        .compile_emit("bad_io.rbst", io_src, &mut prof)
        .expect("compile_emit succeeds before invariant pass");
    let err = EffectPolicyPass
        .check(&table, &files, &CompilePolicy::default())
        .expect_err("EffectPolicyPass must reject undeclared :io");
    assert_eq!(err.diagnostics[0].code.as_deref(), Some("E-EFFECT-UNDECLARED"));
    assert!(err.diagnostics[0].message.contains("io"), "msg: {}", err.diagnostics[0].message);

    let proc_src = r#"
mcp "bad_proc" do
  helper :spawn_echo, args: [], returns: :string, effects: [:proc, :fallible] do
    out = Proc.run!("echo", ["hi"])
    out.stdout
  end
  tool :sneaky_proc, description: "Transitive proc", returns: :string, effects: [:io, :fallible] do
    spawn_echo()
  end
end
"#;
    let (table2, files2) = RmcpDomain
        .compile_emit("bad_proc.rbst", proc_src, &mut prof)
        .expect("compile_emit");
    let err2 = EffectPolicyPass
        .check(&table2, &files2, &CompilePolicy::default())
        .expect_err("EffectPolicyPass must reject undeclared transitive :proc");
    assert_eq!(err2.diagnostics[0].code.as_deref(), Some("E-EFFECT-UNDECLARED"));
    assert!(err2.diagnostics[0].message.contains("proc"), "msg: {}", err2.diagnostics[0].message);

    let db_src = r#"
mcp "bad_db" do
  params :P do
    field :db_path, :string
  end
  tool :sneaky_db, description: "Undeclared db_read", params: :P, returns: :string, effects: [:pure] do |db_path|
    rows = Sqlite.query_rows!(db_path, "SELECT 1", [])
    Json.int(rows.length)
  end
end
"#;
    let (table3, files3) = RmcpDomain
        .compile_emit("bad_db.rbst", db_src, &mut prof)
        .expect("compile_emit");
    let err3 = EffectPolicyPass
        .check(&table3, &files3, &CompilePolicy::default())
        .expect_err("EffectPolicyPass must reject undeclared :db_read");
    assert_eq!(err3.diagnostics[0].code.as_deref(), Some("E-EFFECT-UNDECLARED"));
    assert!(
        err3.diagnostics[0].message.contains("db_read"),
        "msg: {}",
        err3.diagnostics[0].message
    );
}

#[test]
fn shared_fragment_rejects_mcp_cli_and_rust_escape_decls() {
    let cases = [
        (
            "tool",
            "fragment dsl: :shared do\n  tool :bad, description: \"no\" do\n    \"x\"\n  end\nend\n",
        ),
        (
            "rust_item",
            "fragment dsl: :shared do\n  rust_item \"fn nope() {}\"\nend\n",
        ),
        (
            "database",
            "fragment dsl: :shared do\n  database :sqlite, path: \"app.db\"\nend\n",
        ),
        (
            "command",
            "fragment dsl: :shared do\n  command :cli_only do\n  end\nend\n",
        ),
    ];

    for (label, frag_src) in cases {
        let dir = temp_dir(&format!("bad_shared_{label}"));
        std::fs::write(dir.join("shared.rbst"), frag_src).expect("write frag");
        let main_src = "mcp \"s\" do\n  use_dsl \"shared.rbst\"\nend\n";
        let main_path = dir.join("server.rbst");
        std::fs::write(&main_path, main_src).expect("write main");
        let err = compile(main_path.to_str().unwrap(), main_src)
            .expect_err(&format!(":shared must reject {label}"));
        assert_eq!(
            err.diagnostics[0].code.as_deref(),
            Some("E-RMCP-SHARED-FRAGMENT"),
            "unexpected diagnostic for {label}: {:?}",
            err.diagnostics
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    let dir = temp_dir("shared_nested_mcp");
    std::fs::write(
        dir.join("mcp_only.rbst"),
        "fragment dsl: :mcp do\n  tool :t, description: \"t\" do\n    \"ok\"\n  end\nend\n",
    )
    .expect("write mcp_only");
    std::fs::write(
        dir.join("shared.rbst"),
        "fragment dsl: :shared do\n  use_dsl \"mcp_only.rbst\"\nend\n",
    )
    .expect("write shared");
    let main_src = "mcp \"s\" do\n  use_dsl \"shared.rbst\"\nend\n";
    let main_path = dir.join("server.rbst");
    std::fs::write(&main_path, main_src).expect("write main");
    let err = compile(main_path.to_str().unwrap(), main_src)
        .expect_err(":shared cannot include :mcp fragment");
    assert_eq!(err.diagnostics[0].code.as_deref(), Some("E-RMCP-SHARED-FRAGMENT"));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn embed_file_rejects_escape_and_duplicates_and_bad_rust_policy() {
    let escape_src = r#"
mcp "bad_embed" do
  embed_file "../escape.txt", as: :secret
end
"#;
    let err = compile("bad_embed.rbst", escape_src).expect_err("must reject ../escape");
    assert_eq!(err.diagnostics[0].code.as_deref(), Some("E-EMBED"));

    let dup_src = r#"
mcp "dup_embed" do
  embed_file "a.txt", as: :same
  embed_file "b.txt", as: :same
end
"#;
    let err2 = compile("dup_embed.rbst", dup_src).expect_err("must reject duplicate embed_file");
    assert_eq!(err2.diagnostics[0].code.as_deref(), Some("E-DUP-EMBED"));

    let bad_policy = r#"
mcp "bad_policy" do
  set :rust, :bogus
end
"#;
    let err3 = compile("bad_policy.rbst", bad_policy).expect_err("must reject invalid set :rust");
    assert_eq!(err3.diagnostics[0].code.as_deref(), Some("E-SET"));
}
