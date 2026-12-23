use r2r_clap::{emit::cargo_toml, emit_crate, read, ClapDomain};
use r2r_core::{CompilePolicy, DomainRegistry, InvariantSuite};
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

static TMP_SEQ: AtomicU64 = AtomicU64::new(1);

fn make_temp_dir(label: &str) -> PathBuf {
    let n = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("r2r-clap-jsp-{label}-{}-{n}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

fn clap_registry() -> DomainRegistry {
    let mut reg = DomainRegistry::new();
    reg.register(Box::new(ClapDomain)).expect("register clap");
    reg
}

fn run_cargo_locked_offline_first(
    subcmd: &str,
    crate_dir: &std::path::Path,
    target_dir: &std::path::Path,
) -> std::process::Output {
    let run = |offline: bool| {
        let mut cmd = Command::new("cargo");
        cmd.arg(subcmd).arg("--locked");
        if offline {
            cmd.arg("--offline");
        }
        cmd.arg("--target-dir")
            .arg(target_dir)
            .current_dir(crate_dir)
            .env("RUSTFLAGS", "-Dwarnings")
            .output()
            .expect("spawn cargo")
    };
    let out = run(true);
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        if [
            "--offline",
            "no matching package named",
            "attempting to make an HTTP request",
            "failed to select a version",
            "cannot access the network",
        ]
        .iter()
        .any(|p| stderr.contains(p))
        {
            return run(false);
        }
    }
    out
}

#[test]
fn set_profile_compact_default_and_errors() {
    let compact_src = r#"
cli "compactdemo", version: "0.1.0" do
  set :rust, :none
  set :profile, :compact
  command :ok do
    run do
      "ok"
    end
  end
end
"#;
    let ir = read("compactdemo.rbst", compact_src).expect("set :profile, :compact must parse");
    assert!(ir.compact_profile);
    let toml = cargo_toml(&ir);
    for needle in [
        "[profile.release]",
        "lto = \"thin\"",
        "codegen-units = 1",
        "strip = true",
        "panic = \"abort\"",
        "overflow-checks = true",
    ] {
        assert!(toml.contains(needle), "compact Cargo.toml missing `{needle}`:\n{toml}");
    }

    let default_src = compact_src.replace("set :profile, :compact", "set :profile, :default");
    let ir_def = read("defaultdemo.rbst", &default_src).expect("set :profile, :default must parse");
    assert!(!ir_def.compact_profile);
    let toml_def = cargo_toml(&ir_def);
    assert!(toml_def.contains("[profile.release]\noverflow-checks = true\n"));
    assert!(!toml_def.contains("lto = \"thin\""));
    assert!(!toml_def.contains("strip = true"));

    let bogus_src = compact_src.replace("set :profile, :compact", "set :profile, :bogus");
    let err = read("bogus.rbst", &bogus_src).expect_err("invalid :profile value must fail");
    let msg = err.to_string();
    assert!(msg.contains("E-CLI-SET"), "expected E-CLI-SET, got: {msg}");
    assert!(msg.contains("compact") && msg.contains("default"), "got: {msg}");

    let dup_src = compact_src.replace(
        "set :profile, :compact",
        "set :profile, :compact\n  set :profile, :default",
    );
    let dup_err = read("dup.rbst", &dup_src).expect_err("duplicate set :profile must fail");
    assert!(dup_err.to_string().contains("E-CLI-SET"));
    assert!(dup_err.to_string().contains("duplicate"));

    let unknown_src = compact_src.replace("set :profile, :compact", "set :nope, :x");
    let unk_err = read("unk.rbst", &unknown_src).expect_err("unknown set key must fail");
    assert!(unk_err.to_string().contains("E-CLI-SET"));
    assert!(unk_err.to_string().contains(":profile"), "got: {unk_err}");
}

#[test]
fn helper_json_signature_injects_json_read_runtime_tag() {
    let src = r#"
cli "jsontag", version: "0.1.0" do
  set :rust, :none
  helper :node_kind, args: [:json], returns: :string do |v|
    v.type_name
  end
  helper :law_only_kind, args: [:json?], returns: :string do |mv|
    if mv.present?
      mv.type_name
    else
      "none"
    end
  end
  command :go do
    run do
      d = JSON.parse("{\"a\":1}")
      node_kind(d)
    end
  end
  law :law_uses_json do
    law_only_kind(JSON.parse("{}")) == "object"
  end
end
"#;
    let ir = read("jsontag.rbst", src).expect("parse jsontag");
    assert!(ir.stdlib_runtime.contains("json_read"));

    // Helper taking :json without JSON.parse in its own body, called only by a law.
    let law_only_src = r#"
cli "jsonlaw", version: "0.1.0" do
  set :rust, :none
  helper :inspect_opt, args: [:json?], returns: :string do |mv|
    if mv.present?
      mv.type_name
    else
      "none"
    end
  end
  command :ping do
    run do
      "pong"
    end
  end
  law :opt_nil_ok do
    inspect_opt(nil) == "none"
  end
end
"#;
    let ir_law = read("jsonlaw.rbst", law_only_src).expect("parse jsonlaw");
    assert!(!ir_law.stdlib_runtime.contains("json_read"));
    assert!(ir_law.law_stdlib_runtime.contains("json_read"));
}

#[test]
fn pure_dsl_compact_cli_json_helpers_streaming_fast_scanners_and_regex_oracle() {
    let src = r##"
cli "bjqprobe", version: "0.1.0" do
  set :rust, :none
  set :profile, :compact

  args :ScanArgs do
    arg :file, :string
  end

  helper :drill_node, args: [:json, :string_list], returns: :json do |doc, path|
    doc.dig(path)
  end

  helper :summarize_items, args: [:json_list, :json?], returns: :string do |items, extra|
    extra_t = if extra.present?
      extra.type_name
    else
      "none"
    end
    "#{items.length}:#{extra_t}"
  end

  command :scan, args: :ScanArgs, effects: [:io, :fallible] do
    run do |file|
      Io.buffered do
        File.each_line!(file) do |line|
          next if line.strip.empty?
          compacted = JSON.compact!(line)
          raw_name = JSON.extract_path!(line, ["user", "name"], true)
          picked = JSON.extract_paths!(line, ["id", "user.name"])
          doc = JSON.parse(line)
          user = drill_node(doc, ["user"])
          name_v = drill_node(doc, ["user", "name"])
          id_v = doc.get("id")
          items = doc.get("items").array
          summary = summarize_items(items, user)
          num_match = raw_name.match?(/^-?[0-9]+$/)
          id_match = (picked[0] || "").match?(/^-?[0-9]+$/)
          Io.puts("#{compacted}|#{raw_name}|#{picked.join(",")}|#{name_v.string?}:#{id_v.int?}:#{name_v.to_json}:#{user.to_json_sorted}:#{user.type_name}:#{user.length}:#{summary}:#{num_match}:#{id_match}")
        end
      end
      ""
    end
  end
end
"##;
    let reg = clap_registry();
    let unit = reg
        .check_unit("bjqprobe.rbst", src, &CompilePolicy::default(), &InvariantSuite::default_universal())
        .expect("pure-DSL compact CLI must pass all invariants");
    assert!(unit.reflection.pure_dsl);

    let ir = read("bjqprobe.rbst", src).expect("read bjqprobe");
    assert!(ir.compact_profile);
    assert!(ir.stdlib_runtime.contains("json_read"));
    assert!(ir.stdlib_runtime.contains("json_fast"));
    assert!(ir.stdlib_runtime.contains("io_buffered"));

    let base = std::env::var_os("CARGO_TARGET_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| std::env::temp_dir().join("r2r-clap-smoke"));
    let crate_dir = base.join("r2r-clap-bjqprobe-crate");
    let shared_target = base.join("emitted-smoke");
    let pinned = emit_crate(&ir, &crate_dir).expect("emit_crate");
    assert!(pinned, "pure-std JSON/stream CLI must stay pinned to vetted Cargo.lock");

    let main_rs = std::fs::read_to_string(crate_dir.join("src/main.rs")).expect("read main.rs");
    assert!(!main_rs.contains("unsafe"), "emitted main.rs must contain zero unsafe");
    let cargo_toml = std::fs::read_to_string(crate_dir.join("Cargo.toml")).expect("read Cargo.toml");
    assert!(cargo_toml.contains("lto = \"thin\"") && cargo_toml.contains("panic = \"abort\""));

    let build = run_cargo_locked_offline_first("build", &crate_dir, &shared_target);
    assert!(
        build.status.success(),
        "emitted CLI failed cargo build --locked --offline -Dwarnings:\n{}",
        String::from_utf8_lossy(&build.stderr)
    );

    let work = make_temp_dir("run");
    let good_file = work.join("good.ndjson");
    std::fs::write(
        &good_file,
        "  {\"id\": -42, \"user\": {\"z\": 1, \"name\": \"Ada\"}, \"items\": [10, 20]}  \n\n{\"id\": 7, \"user\": {\"name\": \"-99\"}, \"items\": []}\n",
    )
    .expect("write good.ndjson");

    let bin = shared_target.join("debug").join("bjqprobe");
    let run = Command::new(&bin)
        .args(["scan", &good_file.display().to_string()])
        .output()
        .expect("run bjqprobe");
    assert!(run.status.success(), "bjqprobe failed: {}", String::from_utf8_lossy(&run.stderr));
    let expected = concat!(
        "{\"id\":-42,\"user\":{\"z\":1,\"name\":\"Ada\"},\"items\":[10,20]}|Ada|-42,\"Ada\"|true:true:\"Ada\":{\"name\":\"Ada\",\"z\":1}:object:2:2:object:false:true\n",
        "{\"id\":7,\"user\":{\"name\":\"-99\"},\"items\":[]}|-99|7,\"-99\"|true:true:\"-99\":{\"name\":\"-99\"}:object:1:0:object:true:true\n",
    );
    assert_eq!(String::from_utf8_lossy(&run.stdout), expected);

    let bad_file = work.join("bad.ndjson");
    std::fs::write(&bad_file, "{\"id\": 01}\n").expect("write bad.ndjson");
    let bad_run = Command::new(&bin)
        .args(["scan", &bad_file.display().to_string()])
        .output()
        .expect("run bjqprobe on bad input");
    assert!(!bad_run.status.success(), "malformed JSON must exit non-zero");
    assert!(!String::from_utf8_lossy(&bad_run.stderr).trim().is_empty());
    let _ = std::fs::remove_dir_all(&work);
}

#[test]
fn set_parser_direct_clap_and_errors() {
    let direct_src = r#"
cli "directmin", version: "0.1.0" do
  set :rust, :none
  set :parser, :direct
  command :ok do
    run do
      "ok"
    end
  end
end
"#;
    let ir = read("directmin.rbst", direct_src).expect("set :parser, :direct must parse");
    assert!(ir.direct_parser);
    assert!(!ir.uses_memchr());
    let toml = cargo_toml(&ir);
    assert!(!toml.contains("clap ="), "direct parser Cargo.toml must omit clap:\n{toml}");
    assert!(!toml.contains("memchr"), "plain CLI must omit memchr:\n{toml}");
    let lock = r2r_clap::lockfile::pin(&ir).expect("pure direct CLI must emit pinned Cargo.lock");
    assert!(lock.contains("name = \"directmin\""), "lock missing root:\n{lock}");
    assert!(!lock.contains("name = \"clap\""), "direct lock must omit clap:\n{lock}");
    assert!(!lock.contains("dependencies = []"), "lock must not emit empty deps:\n{lock}");

    let clap_src = direct_src.replace("set :parser, :direct", "set :parser, :clap");
    let ir_clap = read("clapmin.rbst", &clap_src).expect("set :parser, :clap must parse");
    assert!(!ir_clap.direct_parser);
    assert!(cargo_toml(&ir_clap).contains("clap ="));

    let bogus_src = direct_src.replace("set :parser, :direct", "set :parser, :bogus");
    let err = read("bogus_parser.rbst", &bogus_src).expect_err("invalid :parser must fail");
    let msg = err.to_string();
    assert!(msg.contains("E-CLI-SET"), "expected E-CLI-SET, got: {msg}");
    assert!(msg.contains("direct") && msg.contains("clap"), "got: {msg}");

    let dup_src = direct_src.replace(
        "set :parser, :direct",
        "set :parser, :direct\n  set :parser, :clap",
    );
    let dup_err = read("dup_parser.rbst", &dup_src).expect_err("duplicate :parser must fail");
    assert!(dup_err.to_string().contains("E-CLI-SET"));
    assert!(dup_err.to_string().contains("duplicate"));
}

#[test]
fn direct_parser_memchr_executable_oracle() {
    let src = r##"
cli "directjq", version: "0.2.0", about: "Zero-clap memchr JSON probe" do
  set :rust, :none
  set :profile, :compact
  set :parser, :direct

  args :EvalArgs do
    flag :raw_output, short: 'r', help: "Output raw strings"
    flag :compact_output, short: 'c', help: "Compact output"
    flag :sort_keys, short: 'S', help: "Sort object keys"
    option :threads, :i64, short: 'j', default: 1, min: 1, max: 64, help: "Worker threads"
    option :mode, :string, enum: ["fast", "strict"], default: "fast"
    arg :filter, :string, help: "Filter expression"
    arg :input, :string, optional: true, help: "Inline JSON payload"
  end

  command :eval_json, args: :EvalArgs, about: "Evaluate filter", effects: [:fallible] do
    run do |raw_output, compact_output, sort_keys, threads, mode, filter, input|
      payload = input || "{\"b\": 1, \"a\": 2}"
      compact = JSON.compact!(payload)
      "r=#{raw_output} c=#{compact_output} S=#{sort_keys} j=#{threads} m=#{mode} f=#{filter} out=#{compact}"
    end
  end

  command :ping, about: "Health check" do
    run do
      "pong"
    end
  end

  law :always_ok do
    true
  end
end
"##;
    let reg = clap_registry();
    let unit = reg
        .check_unit("directjq.rbst", src, &CompilePolicy::default(), &InvariantSuite::default_universal())
        .expect("direct pure-DSL CLI must pass all invariants");
    assert!(unit.reflection.pure_dsl);

    let ir = read("directjq.rbst", src).expect("read directjq");
    assert!(ir.direct_parser);
    assert!(ir.compact_profile);
    assert!(ir.uses_memchr());

    let base = std::env::var_os("CARGO_TARGET_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| std::env::temp_dir().join("r2r-clap-smoke"));
    let crate_dir = base.join("r2r-clap-directjq-crate");
    let shared_target = base.join("emitted-smoke");
    let pinned = emit_crate(&ir, &crate_dir).expect("emit_crate");
    assert!(pinned, "direct + memchr CLI must be pinned to vetted Cargo.lock");

    let toml = std::fs::read_to_string(crate_dir.join("Cargo.toml")).expect("read Cargo.toml");
    assert!(toml.contains("memchr = \"2\""), "missing memchr in Cargo.toml:\n{toml}");
    assert!(!toml.contains("clap ="), "direct Cargo.toml must not depend on clap:\n{toml}");
    let lock = std::fs::read_to_string(crate_dir.join("Cargo.lock")).expect("read Cargo.lock");
    assert!(lock.contains("name = \"memchr\""), "missing memchr in Cargo.lock");
    assert!(!lock.contains("name = \"clap\""), "direct Cargo.lock must not include clap");
    let main_rs = std::fs::read_to_string(crate_dir.join("src/main.rs")).expect("read main.rs");
    assert!(!main_rs.contains("unsafe"), "emitted main.rs must contain zero unsafe");
    assert!(!main_rs.contains("use clap::"), "direct main.rs must not import clap");

    let test_run = run_cargo_locked_offline_first("test", &crate_dir, &shared_target);
    assert!(
        test_run.status.success(),
        "emitted direct CLI failed cargo test --locked --offline -Dwarnings:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&test_run.stdout),
        String::from_utf8_lossy(&test_run.stderr)
    );

    let build = run_cargo_locked_offline_first("build", &crate_dir, &shared_target);
    assert!(
        build.status.success(),
        "emitted direct CLI failed cargo build:\n{}",
        String::from_utf8_lossy(&build.stderr)
    );

    let bin = shared_target.join("debug").join("directjq");
    let run_cli = |args: &[&str]| {
        Command::new(&bin).args(args).output().expect("spawn directjq")
    };

    // Flags, combined clusters (-Sr, -cSr, -Srj4), long flags, options (-j 4, --threads=2), kebab subcommand
    let r1 = run_cli(&["eval-json", "-r", "-c", "-S", "-j", "4", ".a"]);
    assert!(r1.status.success(), "{}", String::from_utf8_lossy(&r1.stderr));
    assert_eq!(String::from_utf8_lossy(&r1.stdout).trim(), "r=true c=true S=true j=4 m=fast f=.a out={\"b\":1,\"a\":2}");

    let r2 = run_cli(&["eval_json", "-Sr", "--threads=2", "--mode", "strict", ".b", "{\"x\": 9}"]);
    assert!(r2.status.success(), "{}", String::from_utf8_lossy(&r2.stderr));
    assert_eq!(String::from_utf8_lossy(&r2.stdout).trim(), "r=true c=false S=true j=2 m=strict f=.b out={\"x\":9}");

    let r3 = run_cli(&["eval-json", "--raw-output", "-Sj4", "--", "-r"]);
    assert!(r3.status.success(), "{}", String::from_utf8_lossy(&r3.stderr));
    assert_eq!(String::from_utf8_lossy(&r3.stdout).trim(), "r=true c=false S=true j=4 m=fast f=-r out={\"b\":1,\"a\":2}");

    // --help, subcommand --help, --version (all exit 0)
    let h_top = run_cli(&["--help"]);
    assert_eq!(h_top.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&h_top.stdout).contains("directjq 0.2.0"));
    assert!(String::from_utf8_lossy(&h_top.stdout).contains("eval-json"));

    let h_sub = run_cli(&["eval-json", "-h"]);
    assert_eq!(h_sub.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&h_sub.stdout).contains("--raw-output"));

    let ver = run_cli(&["--version"]);
    assert_eq!(ver.status.code(), Some(0));
    assert_eq!(String::from_utf8_lossy(&ver.stdout).trim(), "directjq 0.2.0");

    // --json success & error envelopes
    let j_ok = run_cli(&["--json", "ping"]);
    assert_eq!(j_ok.status.code(), Some(0));
    assert_eq!(String::from_utf8_lossy(&j_ok.stdout).trim(), "{\"ok\":true,\"output\":\"pong\"}");

    let j_err = run_cli(&["eval-json", "--json", "--bogus", "."]);
    assert_eq!(j_err.status.code(), Some(2));
    let j_out = String::from_utf8_lossy(&j_err.stdout);
    assert!(j_out.contains("\"ok\":false") && j_out.contains("\"exit\":2"), "got: {j_out}");

    // Negative usage errors (all exit 2)
    assert_eq!(run_cli(&["eval-json", "-z", "."]).status.code(), Some(2));
    assert_eq!(run_cli(&["eval-json"]).status.code(), Some(2));
    assert_eq!(run_cli(&["eval-json", "--threads", "0", "."]).status.code(), Some(2));
    assert_eq!(run_cli(&["eval-json", "--mode", "nope", "."]).status.code(), Some(2));
    assert_eq!(run_cli(&["ping", "extra"]).status.code(), Some(2));
}
