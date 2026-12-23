use r2r_clap::{build_reflection, emit_crate, lockfile, read, ClapDomain};
use r2r_core::{CompilePolicy, Domain, DomainRegistry, Effect, InvariantSuite, Profiler};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

static TMP_SEQ: AtomicU64 = AtomicU64::new(1);

fn make_temp_dir(label: &str) -> PathBuf {
    let n = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("r2r-clap-t12-{label}-{}-{n}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

fn write_file(root: &Path, rel: &str, content: &str) -> PathBuf {
    let p = root.join(rel);
    if let Some(par) = p.parent() {
        std::fs::create_dir_all(par).expect("mkdir parent");
    }
    std::fs::write(&p, content).expect("write fixture");
    p
}

fn clap_registry() -> DomainRegistry {
    let mut reg = DomainRegistry::new();
    reg.register(Box::new(ClapDomain)).expect("register clap");
    reg
}

#[test]
fn multifile_shared_fragment_embed_and_stdlib_builds_and_runs_binary() {
    let root = make_temp_dir("multifile");
    write_file(&root, "assets/banner.txt", "SOKURYU-V1");
    write_file(&root, "dsl/schema.sql", "CREATE TABLE items(id INTEGER);");
    write_file(
        &root,
        "dsl/shared.rbst",
        r#"
fragment dsl: :shared do
  embed_file "schema.sql", as: :schema_sql

  helper :digest_payload, args: [:string], returns: :string, effects: [:crypto] do |text|
    Crypto.sha256_hex(text)
  end

  helper :build_envelope, args: [:string, :string], returns: :string do |tag, val|
    Json.object([
      Json.kv("tag", Json.str(tag)),
      Json.kv("val", Json.str(val)),
      Json.kv("schema", Json.str(embed(:schema_sql))),
    ])
  end

  helper :unused_mcp_only, args: [:string], returns: :string do |x|
    x
  end
end
"#,
    );
    write_file(
        &root,
        "dsl/extra.rbst",
        r##"
fragment dsl: :cli do
  use_dsl "dsl/shared.rbst"

  args :InspectArgs do
    arg :dir, :string
  end

  command :inspect, args: :InspectArgs, effects: [:io, :proc, :crypto, :clock, :fallible] do
    run do |dir|
      joined = Path.contained_join!(dir, "assets/banner.txt")
      entries = Fs.read_dir!(dir)
      out = Proc.run!("echo", ["ok"])
      ts = Time.now_ms()
      h = digest_payload(banner)
      build_envelope(h, "#{joined}|#{entries.length}|#{out.status}|#{ts >= 0}")
    end
  end
end
"##,
    );
    let cli_src = r#"
cli "t12probe", version: "0.1.0" do
  set :rust, :none
  use_dsl "dsl/shared.rbst"
  use_dsl "dsl/extra.rbst"
  embed_file "assets/banner.txt", as: :banner

  command :ping, effects: [:pure] do
    run do
      if true
        return "pong"
      end
      "unreachable"
    end
  end
end
"#;
    let cli_path = write_file(&root, "cli.rbst", cli_src);
    let cli_path_str = cli_path.display().to_string();

    let reg = clap_registry();
    let unit = reg
        .check_unit(&cli_path_str, cli_src, &CompilePolicy::default(), &InvariantSuite::default_universal())
        .expect("multi-file pure-DSL CLI with shared fragment + embed + stdlib must pass all invariants");
    assert!(unit.reflection.pure_dsl);
    let inspect_ep = unit.reflection.entrypoints.iter().find(|e| e.name == "inspect").expect("inspect entrypoint");
    for eff in [Effect::Io, Effect::Proc, Effect::Crypto, Effect::Clock, Effect::Fallible] {
        assert!(inspect_ep.effects.contains(&eff), "expected {eff:?} in {:?}", inspect_ep.effects);
    }

    let ir = read(&cli_path_str, cli_src).expect("read multi-file CliIr");
    assert_eq!(ir.embedded_files.len(), 2);
    assert_eq!(ir.use_dsls, vec!["dsl/shared.rbst".to_string(), "dsl/extra.rbst".to_string()]);
    assert!(!ir.helpers.iter().any(|h| h.name == "unused_mcp_only"), "unused shared helper must be pruned");
    let json = serde_json::to_string(&ir).expect("serialize CliIr");
    let roundtrip: r2r_clap::CliIr = serde_json::from_str(&json).expect("deserialize CliIr");
    assert_eq!(roundtrip, ir);

    // Executable oracle: compile emitted crate with cargo build --locked -Dwarnings and execute binary.
    let base = std::env::var_os("CARGO_TARGET_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| std::env::temp_dir().join("r2r-clap-smoke"));
    let crate_dir = base.join("r2r-clap-t12-probe-crate");
    let shared_target = base.join("emitted-smoke");
    let pinned = emit_crate(&ir, &crate_dir).expect("emit_crate");
    assert!(pinned, "non-sqlite stdlib CLI must stay pinned to vetted Cargo.lock");
    let main_rs = std::fs::read_to_string(crate_dir.join("src/main.rs")).expect("read emitted main.rs");
    assert!(!main_rs.contains("unsafe"), "emitted main.rs must contain zero unsafe");

    let build = Command::new("cargo")
        .args(["build", "--locked", "--target-dir"])
        .arg(&shared_target)
        .current_dir(&crate_dir)
        .env("RUSTFLAGS", "-Dwarnings")
        .output()
        .expect("spawn cargo build");
    assert!(
        build.status.success(),
        "emitted CLI failed cargo build --locked -Dwarnings:\n{}",
        String::from_utf8_lossy(&build.stderr)
    );

    let bin = shared_target.join("debug").join("t12probe");
    let run = Command::new(&bin)
        .args(["inspect", &root.display().to_string()])
        .output()
        .expect("execute compiled CLI binary");
    assert!(run.status.success(), "binary failed: {}", String::from_utf8_lossy(&run.stderr));
    let stdout = String::from_utf8_lossy(&run.stdout);
    assert!(stdout.contains("CREATE TABLE items(id INTEGER);"), "missing embedded schema in stdout: {stdout}");
    assert!(stdout.contains("|0|true"), "expected proc status 0 and positive clock in stdout: {stdout}");
    let ping = Command::new(&bin).arg("ping").output().expect("run ping");
    assert!(ping.status.success() && String::from_utf8_lossy(&ping.stdout).trim() == "pong");
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn set_rust_allow_and_none_unified() {
    let reg = clap_registry();
    let allow_src = r#"
cli "allowdemo", version: "0.1.0" do
  set :rust, :allow
  rust_item "fn raw_val() -> i64 { 7 }"
  rust_fn :raw_val, args: [], returns: :i64
  command :go do
    run do
      raw_val().to_s
    end
  end
end
"#;
    let ir = read("allowdemo.rbst", allow_src).expect("set :rust, :allow must parse");
    assert!(!ir.pure_dsl);
    reg.check_unit("allowdemo.rbst", allow_src, &CompilePolicy::default(), &InvariantSuite::default_universal())
        .expect("set :rust, :allow must permit rust_item under default policy");

    let none_src = allow_src.replace("set :rust, :allow", "set :rust, :none");
    let err = reg
        .check_unit("nonedemo.rbst", &none_src, &CompilePolicy::default(), &InvariantSuite::default_universal())
        .expect_err("set :rust, :none must reject rust_item");
    assert!(err.to_string().contains("rust_item") || err.to_string().contains("pure"), "got: {err}");
}

#[test]
fn effect_policy_pass_rejects_undeclared_proc_io_db_read_and_transitive_effects() {
    let reg = clap_registry();
    let policy = CompilePolicy::default();
    let suite = InvariantSuite::default_universal();

    let cases = [
        ("undeclared proc", r#"
cli "e1", version: "0.1.0" do
  command :go, effects: [:fallible] do
    run do
      Proc.run!("echo", ["hi"]).stdout
    end
  end
end
"#),
        ("undeclared io", r#"
cli "e2", version: "0.1.0" do
  command :go, effects: [:fallible] do
    run do
      Fs.read_dir!(".").length.to_s
    end
  end
end
"#),
        ("undeclared db_read", r#"
cli "e3", version: "0.1.0" do
  command :go, effects: [:fallible] do
    run do
      Sqlite.query_rows!("app.db", "SELECT 1", []).length.to_s
    end
  end
end
"#),
        ("transitive helper proc", r#"
cli "e4", version: "0.1.0" do
  helper :shell_out, args: [], returns: :string, effects: [:proc, :fallible] do
    Proc.run!("echo", ["x"]).stdout
  end
  command :go, effects: [:fallible] do
    run do
      shell_out()
    end
  end
end
"#),
    ];

    for (label, src) in cases {
        let err = reg
            .check_unit("eff.rbst", src, &policy, &suite)
            .expect_err(&format!("{label} must be rejected by EffectPolicyPass"));
        assert!(
            err.diagnostics.iter().any(|d| d.code.as_deref() == Some("E-EFFECT-UNDECLARED")),
            "{label} expected E-EFFECT-POLICY, got: {err}"
        );
    }
}

#[test]
fn shared_fragment_rejects_domain_and_rust_decls_and_cycles() {
    for (label, bad_decl) in [
        ("command", "command :bad do\n    run do\n      \"x\"\n    end\n  end"),
        ("args", "args :BadArgs do\n    arg :x, :string\n  end"),
        ("tool", "tool :bad do\n  end"),
        ("resource", "resource :bad do\n  end"),
        ("rust_item", r#"rust_item "fn x() {}""#),
        ("rust_fn", "rust_fn :x, args: [], returns: :i64"),
        ("rust_crate", "rust_crate \"serde\", \"1\""),
    ] {
        let root = make_temp_dir(&format!("bad-shared-{label}"));
        write_file(&root, "shared.rbst", &format!("fragment dsl: :shared do\n  {bad_decl}\nend\n"));
        let src = "cli \"bad\", version: \"0.1.0\" do\n  use_dsl \"shared.rbst\"\n  command :ok do\n    run do\n      \"ok\"\n    end\n  end\nend\n";
        let p = write_file(&root, "cli.rbst", src);
        let err = read(&p.display().to_string(), src).expect_err(&format!("{label} must fail in :shared"));
        assert_eq!(err.diagnostics[0].code.as_deref(), Some("E-CLI-FRAGMENT"), "{label}: {err}");
        let _ = std::fs::remove_dir_all(&root);
    }

    // Cycle detection.
    let cyc = make_temp_dir("cycle");
    write_file(&cyc, "a.rbst", "fragment dsl: :shared do\n  use_dsl \"b.rbst\"\nend\n");
    write_file(&cyc, "b.rbst", "fragment dsl: :shared do\n  use_dsl \"a.rbst\"\nend\n");
    let src = "cli \"cyc\", version: \"0.1.0\" do\n  use_dsl \"a.rbst\"\n  command :ok do\n    run do\n      \"ok\"\n    end\n  end\nend\n";
    let p = write_file(&cyc, "cli.rbst", src);
    let err = read(&p.display().to_string(), src).expect_err("cyclic use_dsl must fail");
    assert_eq!(err.diagnostics[0].code.as_deref(), Some("E-CLI-FRAGMENT-CYCLE"), "got: {err}");
    let _ = std::fs::remove_dir_all(&cyc);

    // :shared fragment must not include a :cli fragment.
    let mix = make_temp_dir("shared-includes-cli");
    write_file(&mix, "cli_only.rbst", "fragment dsl: :cli do\n  command :c do\n    run do\n      \"c\"\n    end\n  end\nend\n");
    write_file(&mix, "shared.rbst", "fragment dsl: :shared do\n  use_dsl \"cli_only.rbst\"\nend\n");
    let mix_src = "cli \"mix\", version: \"0.1.0\" do\n  use_dsl \"shared.rbst\"\n  command :ok do\n    run do\n      \"ok\"\n    end\n  end\nend\n";
    let p_mix = write_file(&mix, "cli.rbst", mix_src);
    let err_mix = read(&p_mix.display().to_string(), mix_src).expect_err(":shared must reject :cli include");
    assert_eq!(err_mix.diagnostics[0].code.as_deref(), Some("E-CLI-FRAGMENT"), "got: {err_mix}");
    let _ = std::fs::remove_dir_all(&mix);
}

#[test]
fn embed_file_rejects_traversal_and_duplicates() {
    let root = make_temp_dir("embed-neg");
    write_file(&root, "a.txt", "hello");
    let esc_src = r#"
cli "esc", version: "0.1.0" do
  embed_file "../escape.txt", as: :bad
  command :ok do
    run do
      "ok"
    end
  end
end
"#;
    let p = write_file(&root, "cli.rbst", esc_src);
    let err = read(&p.display().to_string(), esc_src).expect_err("../escape must fail");
    assert_eq!(err.diagnostics[0].code.as_deref(), Some("E-EMBED"), "got: {err}");

    let dup_src = r#"
cli "dup", version: "0.1.0" do
  embed_file "a.txt", as: :same
  embed_file "a.txt", as: :same
  command :ok do
    run do
      "ok"
    end
  end
end
"#;
    let p2 = write_file(&root, "dup.rbst", dup_src);
    let err2 = read(&p2.display().to_string(), dup_src).expect_err("duplicate embed_file as: must fail");
    assert_eq!(err2.diagnostics[0].code.as_deref(), Some("E-EMBED"), "got: {err2}");
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn declarative_database_sqlite_and_dynamic_sqlite_emit_rusqlite_and_enforce_effects() {
    let decl_src = r#"
cli "taskdb", version: "0.1.0" do
  set :rust, :none
  database :sqlite, path: ":memory:"

  table :tasks do
    column :id, :i64, primary_key: true
    column :title, :string, null: false
  end

  record :Task do
    field :id, :i64
    field :title, :string
  end

  query :list_tasks, returns: list(:Task), sql: "SELECT id, title FROM tasks ORDER BY id"
  query :count_tasks, returns: :i64, sql: "SELECT COUNT(*) FROM tasks"
  execute :add_task, args: { title: :string }, sql: "INSERT INTO tasks (title) VALUES (:title)"

  args :AddArgs do
    arg :title, :string
  end

  command :add, args: :AddArgs, effects: [:db_write, :fallible] do
    run do |title|
      n = db.add_task(title: title)
      "added=#{n}"
    end
  end

  command :list, effects: [:db_read, :fallible] do
    run do
      db.list_tasks()
    end
  end

  command :count, effects: [:db_read, :fallible] do
    run do
      db.count_tasks().to_s
    end
  end
end
"#;
    let mut prof = Profiler::new("taskdb.rbst", decl_src.len());
    let (table, files) = ClapDomain.compile_emit("taskdb.rbst", decl_src, &mut prof).expect("compile_emit declarative sqlite");
    assert!(files.contains_key("src/db.rs"), "must emit src/db.rs");
    assert!(!files.contains_key("Cargo.lock"), "sqlite CLI must not emit stale Cargo.lock");
    assert!(files["Cargo.toml"].contains("rusqlite"), "Cargo.toml must declare rusqlite");
    assert!(files["src/main.rs"].contains("mod db;"), "main.rs must include mod db;");
    assert!(!files["src/main.rs"].contains("unsafe"), "main.rs must contain zero unsafe");
    assert!(!files["src/db.rs"].contains("unsafe"), "db.rs must contain zero unsafe");

    let add_ep = table.entrypoints.iter().find(|e| e.name == "add").unwrap();
    assert!(add_ep.effects.contains(&Effect::DbWrite));
    let list_ep = table.entrypoints.iter().find(|e| e.name == "list").unwrap();
    assert!(list_ep.effects.contains(&Effect::DbRead));

    let reg = clap_registry();
    reg.check_unit("taskdb.rbst", decl_src, &CompilePolicy::default(), &InvariantSuite::default_universal())
        .expect("declarative sqlite CLI must pass EffectPolicyPass and RustEscapePolicyPass");

    // Reject undeclared :db_write on declarative db.<execute>.
    let bad_eff = decl_src.replace("effects: [:db_write, :fallible]", "effects: [:db_read, :fallible]");
    let err = reg
        .check_unit("taskdb.rbst", &bad_eff, &CompilePolicy::default(), &InvariantSuite::default_universal())
        .expect_err("undeclared :db_write on db.add_task must fail");
    assert!(err.diagnostics.iter().any(|d| d.code.as_deref() == Some("E-EFFECT-UNDECLARED")));

    // Dynamic Sqlite.* stdlib path.
    let dyn_src = r#"
cli "dynsql", version: "0.1.0" do
  set :rust, :none
  args :SqlArgs do
    arg :db_path, :string
  end
  command :query, args: :SqlArgs, effects: [:db_read, :db_write, :fallible] do
    run do |db_path|
      Sqlite.exec_batch!(db_path, "CREATE TABLE IF NOT EXISTS kv(k TEXT);")
      Sqlite.exec!(db_path, "INSERT INTO kv(k) VALUES (?1)", ["v1"])
      rows = Sqlite.query_rows!(db_path, "SELECT k FROM kv", [])
      rows.length.to_s
    end
  end
end
"#;
    let ir = read("dynsql.rbst", dyn_src).expect("read dynamic sqlite CLI");
    assert!(ir.uses_sqlite_runtime);
    assert!(lockfile::pin(&ir).is_none());
    let mut prof2 = Profiler::new("dynsql.rbst", dyn_src.len());
    let (_t2, f2) = ClapDomain.compile_emit("dynsql.rbst", dyn_src, &mut prof2).expect("compile_emit dynamic sqlite");
    assert!(f2["Cargo.toml"].contains(r#"rusqlite = { version = "0.42", features = ["bundled"] }"#));
    assert!(f2["src/main.rs"].contains("fn r2r_sqlite_query_rows"));
    assert!(!f2.contains_key("Cargo.lock"));
    assert!(build_reflection(&ir).entrypoints[0].effects.contains(&Effect::DbRead));
    assert!(build_reflection(&ir).entrypoints[0].effects.contains(&Effect::DbWrite));
}

#[test]
fn json_parse_and_base64_cli_builds_and_runs_with_zero_extra_deps() {
    let cli_src = r##"
cli "jsonprobe", version: "0.1.0" do
  set :rust, :none

  args :ParseArgs do
    arg :raw, :string
  end

  command :inspect, args: :ParseArgs, effects: [:pure] do
    run do |raw|
      if !JSON.valid?(raw)
        "INVALID"
      else
        doc = JSON.parse(raw)
        name = doc.str("name")
        b64 = Base64.encode(name)
        "#{name}|#{doc.int("count")}|#{b64}"
      end
    end
  end
end
"##;
    let ir = read("jsonprobe.rbst", cli_src).expect("read jsonprobe CLI");
    let base = std::env::var_os("CARGO_TARGET_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| std::env::temp_dir().join("r2r-clap-smoke"));
    let crate_dir = base.join("r2r-clap-d1-jsonprobe-crate");
    let shared_target = base.join("emitted-smoke");
    let pinned = emit_crate(&ir, &crate_dir).expect("emit_crate");
    assert!(pinned, "JSON.parse + Base64.encode CLI must stay pinned with zero extra Cargo deps");
    let cargo_toml = std::fs::read_to_string(crate_dir.join("Cargo.toml")).expect("read Cargo.toml");
    assert!(!cargo_toml.contains("serde_json"), "must not depend on serde_json:\n{cargo_toml}");
    assert!(!cargo_toml.contains("base64"), "must not depend on base64:\n{cargo_toml}");

    let build = Command::new("cargo")
        .args(["build", "--locked", "--target-dir"])
        .arg(&shared_target)
        .current_dir(&crate_dir)
        .env("RUSTFLAGS", "-Dwarnings")
        .output()
        .expect("spawn cargo build");
    assert!(
        build.status.success(),
        "jsonprobe CLI failed cargo build --locked -Dwarnings:\n{}",
        String::from_utf8_lossy(&build.stderr)
    );

    let bin = shared_target.join("debug").join("jsonprobe");
    let run = Command::new(&bin)
        .args(["inspect", r#"{"name":"rex","count":7}"#])
        .output()
        .expect("run jsonprobe");
    assert!(run.status.success(), "jsonprobe failed: {}", String::from_utf8_lossy(&run.stderr));
    assert_eq!(String::from_utf8_lossy(&run.stdout).trim(), "rex|7|cmV4");

    let bad = Command::new(&bin)
        .args(["inspect", "{bad"])
        .output()
        .expect("run jsonprobe invalid");
    assert!(bad.status.success());
    assert_eq!(String::from_utf8_lossy(&bad.stdout).trim(), "INVALID");
}

#[test]
fn stdin_and_io_cli_builds_and_runs_with_zero_extra_deps() {
    use std::io::Write as _;
    use std::process::Stdio;
    let cli_src = r##"
cli "stdioprobe", version: "0.1.0" do
  set :rust, :none

  command :guard, effects: [:io, :fallible] do
    run do
      raw = Stdin.read_all!
      if !JSON.valid?(raw)
        Io.eprintln("audit: invalid")
        "INVALID"
      else
        doc = JSON.parse(raw)
        action = doc.str("action")
        if action == "allow"
          Io.eprintln("audit: allow")
          ""
        else
          Io.eprintln("audit: deny")
          "DENY"
        end
      end
    end
  end

  command :nul, effects: [:io] do
    run do
      Io.print("alpha\0beta\0")
      ""
    end
  end

  command :say, effects: [:io] do
    run do
      Io.puts("hello-puts")
      ""
    end
  end
end
"##;
    let ir = read("stdioprobe.rbst", cli_src).expect("read stdioprobe CLI");
    let base = std::env::var_os("CARGO_TARGET_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| std::env::temp_dir().join("r2r-clap-smoke"));
    let crate_dir = base.join("r2r-clap-d3-stdioprobe-crate");
    let shared_target = base.join("emitted-smoke");
    let pinned = emit_crate(&ir, &crate_dir).expect("emit_crate");
    assert!(pinned, "Stdin + Io + JSON CLI must stay pinned with zero extra Cargo deps");
    let cargo_toml = std::fs::read_to_string(crate_dir.join("Cargo.toml")).expect("read Cargo.toml");
    assert!(!cargo_toml.contains("serde_json"), "must not depend on serde_json:\n{cargo_toml}");

    let build = Command::new("cargo")
        .args(["build", "--locked", "--target-dir"])
        .arg(&shared_target)
        .current_dir(&crate_dir)
        .env("RUSTFLAGS", "-Dwarnings")
        .output()
        .expect("spawn cargo build");
    assert!(
        build.status.success(),
        "stdioprobe CLI failed cargo build --locked -Dwarnings:\n{}",
        String::from_utf8_lossy(&build.stderr)
    );

    let bin = shared_target.join("debug").join("stdioprobe");
    let run_piped = |sub: &str, input: &[u8]| {
        let mut child = Command::new(&bin)
            .arg(sub)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn stdioprobe");
        child.stdin.take().unwrap().write_all(input).expect("write stdin");
        child.wait_with_output().expect("wait stdioprobe")
    };

    let allow = run_piped("guard", br#"{"action":"allow"}"#);
    assert!(allow.status.success(), "guard allow failed: {}", String::from_utf8_lossy(&allow.stderr));
    assert_eq!(allow.stdout, b"", "returning empty string must emit exact zero bytes on stdout");
    assert_eq!(String::from_utf8_lossy(&allow.stderr), "audit: allow\n");

    let deny = run_piped("guard", br#"{"action":"deny"}"#);
    assert!(deny.status.success());
    assert_eq!(deny.stdout, b"DENY\n");
    assert_eq!(String::from_utf8_lossy(&deny.stderr), "audit: deny\n");

    let bad_utf8 = run_piped("guard", &[0xff, 0xfe]);
    assert!(!bad_utf8.status.success(), "invalid UTF-8 stdin must fail");
    assert!(String::from_utf8_lossy(&bad_utf8.stderr).contains("not valid UTF-8"));

    let nul = Command::new(&bin).arg("nul").output().expect("run nul");
    assert!(nul.status.success());
    assert_eq!(nul.stdout, b"alpha\0beta\0", "Io.print + empty return must emit raw NUL bytes with no trailing newline");

    let say = Command::new(&bin).arg("say").output().expect("run say");
    assert!(say.status.success());
    assert_eq!(say.stdout, b"hello-puts\n");
}
