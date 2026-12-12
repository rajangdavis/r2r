use r2r_rmcp::lockfile::{pin, vetted_names};
use r2r_core::{CompilePolicy, DomainRegistry, InvariantSuite};
use r2r_rmcp::{compile, emit_files, emit_part_files, RmcpDomain};
use std::path::PathBuf;
use std::process::Command;

fn smoke_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "r2r_rmcp_emit_{tag}_{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("create temp smoke dir");
    dir
}

fn smoke_target_dir() -> PathBuf {
    let dir = std::env::temp_dir().join("r2r_rmcp_emit_smoke_target");
    std::fs::create_dir_all(&dir).expect("create smoke target dir");
    dir
}


fn run_cargo_mode(
    prefix_args: &[&str],
    manifest: &std::path::Path,
    target_dir: Option<&std::path::Path>,
    deny_warnings: bool,
    locked: bool,
) -> std::process::Output {
    let run = |offline: bool| {
        let mut cmd = Command::new("cargo");
        cmd.args(prefix_args);
        if locked {
            cmd.arg("--locked");
        }
        if offline {
            cmd.arg("--offline");
        }
        cmd.arg("--manifest-path").arg(manifest);
        if let Some(td) = target_dir {
            cmd.env("CARGO_TARGET_DIR", td);
        }
        if deny_warnings {
            cmd.env("RUSTFLAGS", "-Dwarnings");
        }
        cmd.output().expect("cargo command should run")
    };
    let out = run(true);
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr);
        if err.contains("--offline")
            || err.contains("no matching package named")
            || err.contains("attempting to make an HTTP request")
            || err.contains("failed to select a version")
            || err.contains("cannot access the network")
        {
            return run(false);
        }
    }
    out
}

fn run_cargo_locked(
    prefix_args: &[&str],
    manifest: &std::path::Path,
    target_dir: Option<&std::path::Path>,
    deny_warnings: bool,
) -> std::process::Output {
    run_cargo_mode(prefix_args, manifest, target_dir, deny_warnings, true)
}

fn assert_locked_matches(dir: &PathBuf, pinned_lock: &str) {
    let out = run_cargo_locked(&["metadata", "--format-version", "1"], &dir.join("Cargo.toml"), None, false);
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr).into_owned();
        let _ = run_cargo_mode(&["metadata", "--format-version", "1"], &dir.join("Cargo.toml"), None, false, false);
        let actual = std::fs::read_to_string(dir.join("Cargo.lock")).unwrap_or_default();
        let a_pkgs: std::collections::BTreeMap<&str, &str> = pinned_lock
            .split("[[package]]\n")
            .skip(1)
            .filter_map(|b| Some((b.lines().next()?, b)))
            .collect();
        let b_pkgs: std::collections::BTreeMap<&str, &str> = actual
            .split("[[package]]\n")
            .skip(1)
            .filter_map(|b| Some((b.lines().next()?, b)))
            .collect();
        let mut diffs = Vec::new();
        for (k, v) in &b_pkgs {
            if a_pkgs.get(k) != Some(v) {
                diffs.push(format!("=== DIFF {k} ===\n--- pinned ---\n{}\n+++ cargo +++\n{v}", a_pkgs.get(k).copied().unwrap_or("<missing>")));
            }
        }
        for k in a_pkgs.keys() {
            if !b_pkgs.contains_key(k) {
                diffs.push(format!("=== EXTRA IN PINNED {k} ==="));
            }
        }
        panic!("cargo metadata --locked failed:\n{err}\n{}", diffs.join("\n"));
    }
}

fn write_emitted(dir: &PathBuf, files: &std::collections::BTreeMap<String, String>) {
    for (rel, content) in files {
        let full = dir.join(rel);
        if let Some(p) = full.parent() {
            std::fs::create_dir_all(p).expect("create parent dirs");
        }
        std::fs::write(full, content).expect("write emitted file");
    }
}

#[test]
fn vetted_lockfile_pins_minimal_and_rejects_unknown() {
    let names = vetted_names();
    for expected in ["rmcp", "serde", "serde_json", "schemars", "tokio", "anyhow", "axum", "regex"]
    {
        assert!(names.contains(expected), "vetted lock must contain {expected}");
    }

    let pinned = pin(
        "demo_stdio",
        "0.1.0",
        &["anyhow", "rmcp", "schemars", "serde", "serde_json", "tokio"],
    )
    .expect("stdio deps must pin cleanly");
    assert!(pinned.contains("version = 4"));
    assert!(pinned.contains(r#"name = "demo_stdio""#));
    assert!(pinned.contains(r#"name = "rmcp""#));
    assert!(pinned.contains(r#"version = "3.10.0""#));
    assert!(
        !pinned.contains(r#"name = "regex""#),
        "unused regex crate must be trimmed from lockfile"
    );

    assert!(
        pin("demo_bad", "0.1.0", &["rmcp", "nonexistent_crate_xyz_999"]).is_none(),
        "unknown crate must return None"
    );
}

#[test]
fn cargo_lock_omitted_for_unvetted_path_or_tls_crates() {
    let unvetted_src = r##"
mcp "custom_srv", version: "0.1.0" do
  rust_crate "some_unvetted_crate_xyz", "0.1"
  tool :ping, description: "Ping" do
    body do
      "pong"
    end
  end
  transport :stdio
end
"##;
    let ir = compile("custom.rbst", unvetted_src).unwrap();
    let files = emit_files(&ir);
    assert!(!files.contains_key("Cargo.lock"));
    assert!(files["Cargo.toml"].contains(r#"some_unvetted_crate_xyz = "0.1""#));

    let tls_src = r##"
mcp "tls_only", version: "0.1.0" do
  set :fips, :strict
  tool :ping, description: "Ping" do
    body do
      "pong"
    end
  end
  transport :http, port: 8089
end
"##;
    let tls_ir = compile("tls_only.rbst", tls_src).unwrap();
    let tls_files = emit_files(&tls_ir);
    assert!(!tls_files.contains_key("Cargo.lock"));
    assert!(tls_files.contains_key("src/tls.rs"));
}

#[test]
fn emit_part_files_omits_main_entrypoint() {
    let src = r##"
mcp "embed_srv", version: "0.1.0" do
  tool :hello, description: "Hello" do
    body do
      "world"
    end
  end
  transport :http, port: 9123
end
"##;
    let ir = compile("embed.rbst", src).unwrap();
    let part = emit_part_files(&ir);
    assert!(part.contains_key("mod.rs"));
    assert!(part.contains_key("types.rs"));
    assert!(part["mod.rs"].contains("pub async fn run()"));
    assert!(!part["mod.rs"].contains("async fn main()"));
}

#[test]
fn stdio_full_featured_crate_compiles_locked_without_warnings() {
    let src = r##"
mcp "smoke_stdio",
    version: "0.1.0",
    title: "Smoke Stdio Server",
    description: "End-to-end compile smoke server",
    instructions: "Read smoke://guide first." do
  setting :api_key, env: "SMOKE_API_KEY", secret: true, description: "API key"
  setting :region, env: "SMOKE_REGION", default: "us-east-1"

  helper :check_nonempty, args: [:string], returns: :string do |s|
    raise "error: empty input" if s.empty?
    s
  end

  params :AddParams do
    field :a, :i64, min: -100, max: 100, description: "First number"
    field :b, :i64, default: 1, min: 0, max: 100, description: "Second number"
    field :label, :string, optional: true, max_length: 32
    field :mode, :string, default: "sum", enum: ["sum", "diff"]
  end

  tool :calc, params: :AddParams, title: "Calculate", description: "Calculate a and b",
       read_only: true, idempotent: true do
    body do |a, b, label, mode|
      tag = label || "result"
      val = if mode == "diff"
        a - b
      else
        a + b
      end
      "#{tag}=#{val} (#{setting(:region)})"
    end
  end

  params :DangerParams do
    field :target, :string, pattern: "^[a-z0-9_-]{1,32}$"
  end

  tool :danger_op, params: :DangerParams, description: "Dangerous op requiring elicit",
       read_only: false, destructive: true do
    body do |target|
      clean = check_nonempty(target)
      ans = elicit(
        "Confirm operation on #{clean}",
        schema: {
          "type" => "object",
          "properties" => {
            "confirm" => { "type" => "string" }
          },
          "required" => ["confirm"]
        }
      )
      raise "cancelled" unless ans.action == "accept"
      "done:#{clean}:#{ans.content.to_s}"
    end
  end

  params :WatchParams do
    field :steps, :i64, default: 2, min: 1, max: 10
  end

  tool :watch_job, params: :WatchParams, description: "Task tool with progress",
       read_only: true, task: true, task_ttl_ms: 60_000, task_poll_ms: 500 do
    body do |steps|
      (1..steps).each do |step|
        raise "cancelled" if cancelled?
        progress(step, total: steps, message: "step #{step}/#{steps}")
      end
      "watched:#{steps}"
    end
  end

  resource :guide, uri: "smoke://guide", title: "Guide", mime_type: "text/markdown" do
    body do
      "Region: #{setting(:region)}"
    end
  end

  params :ItemParams do
    field :id, :string, pattern: "^[a-f0-9]{4,16}$"
    field :offset, :string, optional: true, pattern: "^[0-9]{1,4}$"
    field :limit, :string, optional: true, pattern: "^[0-9]{1,4}$"
  end

  resource :item, uri: "smoke://items/{id}{?offset,limit}", params: :ItemParams,
           title: "Item Slice", mime_type: "text/plain" do
    body do |id, offset, limit|
      off = (offset || "0").to_i
      lim = (limit || "50").to_i
      "item=#{id} off=#{off} lim=#{lim}"
    end
  end

  params :PromptParams do
    field :topic, :string, min_length: 1, max_length: 64
  end

  prompt :explain, params: :PromptParams, title: "Explain Topic", description: "Explain a topic" do
    body do |topic|
      t = check_nonempty(topic)
      "Please explain #{t}."
    end
  end

  transport :stdio
end
"##;
    let ir = compile("smoke_stdio.rbst", src).expect("stdio smoke should compile");
    let files = emit_files(&ir);
    assert!(files.contains_key("Cargo.lock"), "vetted Cargo.lock must be emitted");
    assert!(files["Cargo.toml"].contains(r#"version = "=3.10.0""#));
    assert!(files["Cargo.toml"].contains(r#""elicitation""#));
    assert!(files["src/main.rs"].contains("InputRequiredResult"));
    assert!(files["src/main.rs"].contains("TaskManager"));

    let dir = smoke_dir("stdio");
    write_emitted(&dir, &files);
    assert_locked_matches(&dir, &files["Cargo.lock"]);

    let target = smoke_target_dir();
    let out = run_cargo_locked(&["test"], &dir.join("Cargo.toml"), Some(&target), true);

    let _ = std::fs::remove_dir_all(&dir);
    assert!(
        out.status.success(),
        "stdio smoke cargo test --locked failed:\nSTDOUT:\n{}\nSTDERR:\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn http_bearer_and_mrtr_elicit_crate_compiles_locked_without_warnings() {
    let src = r##"
mcp "smoke_http",
    version: "0.1.0",
    title: "Smoke HTTP Server",
    description: "Streamable HTTP + Bearer auth + MRTR elicit compile smoke" do
  setting :token, env: "SMOKE_HTTP_TOKEN", secret: true
  setting :http_port, env: "SMOKE_HTTP_PORT", default: 18790, type: :i64

  params :EchoParams do
    field :msg, :string, min_length: 1, max_length: 128
  end

  tool :echo, params: :EchoParams, description: "Echo with elicit", destructive: true do
    body do |msg|
      ans = elicit(
        "Confirm echo: #{msg}",
        schema: {
          "type" => "object",
          "properties" => { "confirm" => { "type" => "string" } },
          "required" => ["confirm"]
        }
      )
      raise "declined" unless ans.action == "accept"
      msg
    end
  end

  transport :http,
            port: setting(:http_port),
            bind: "127.0.0.1",
            auth_setting: :token,
            allowed_hosts: ["localhost", "127.0.0.1"]
end
"##;
    let ir = compile("smoke_http.rbst", src).expect("http smoke should compile");
    let files = emit_files(&ir);
    assert!(files.contains_key("Cargo.lock"), "http Cargo.lock must be emitted");
    assert!(files["Cargo.toml"].contains("transport-streamable-http-server"));
    assert!(files["src/main.rs"].contains("require_bearer"));
    assert!(files["src/main.rs"].contains("with_allowed_hosts"));
    assert!(files["src/main.rs"].contains("fn http_port()"));

    let dir = smoke_dir("http");
    write_emitted(&dir, &files);

    let target = smoke_target_dir();
    let out = run_cargo_locked(&["check"], &dir.join("Cargo.toml"), Some(&target), true);

    let _ = std::fs::remove_dir_all(&dir);
    assert!(
        out.status.success(),
        "http smoke cargo check --locked failed:\nSTDOUT:\n{}\nSTDERR:\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn plain_stdio_and_plain_http_without_elicit_match_cargo_locked_offline() {
    for (tag, transport) in [
        ("plain_stdio", "transport :stdio"),
        ("plain_http", "transport :http, port: 18791"),
    ] {
        let src = format!(
            "mcp \"{tag}\", version: \"0.1.0\" do\n  tool :ping, description: \"Ping\" do\n    body do\n      \"pong\"\n    end\n  end\n  {transport}\nend\n"
        );
        let ir = compile(&format!("{tag}.rbst"), &src).unwrap();
        let files = emit_files(&ir);
        let lock = files.get("Cargo.lock").expect("Cargo.lock must be emitted");
        let dir = smoke_dir(tag);
        write_emitted(&dir, &files);
        assert_locked_matches(&dir, lock);
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[test]
fn sibling_gh_mcp_builds_locked_and_passes_full_e2e_when_present() {
    let gh_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../../gh_mcp");
    if !gh_dir.join("gh_readonly.rbst").is_file() {
        return;
    }

    let work = smoke_dir("gh_mcp_e2e");
    let target = smoke_target_dir();
    let specs = [
        ("gh_readonly", "gh_readonly.rbst"),
        ("gh", "gh.rbst"),
        ("gh_http", "gh_http.rbst"),
    ];

    let mut reg = DomainRegistry::new();
    reg.register(Box::new(RmcpDomain)).expect("register RmcpDomain");
    let suite = InvariantSuite::default_universal();
    let policy = CompilePolicy::default();

    for (name, file) in specs {
        let spec_path = gh_dir.join(file);
        let src = std::fs::read_to_string(&spec_path).expect("read gh_mcp spec");
        let unit = reg
            .emit_unit(&spec_path.to_string_lossy(), &src, &policy, &suite)
            .unwrap_or_else(|e| panic!("emit_unit {file} failed: {e}"));
        let files = &unit.files;
        assert!(
            files.contains_key("Cargo.lock"),
            "{file} must emit a vetted Cargo.lock"
        );
        let out_dir = work.join(name);
        write_emitted(&out_dir, files);
        assert_locked_matches(&out_dir, &files["Cargo.lock"]);

        for subcmd in ["test", "build"] {
            let out = run_cargo_locked(&[subcmd], &out_dir.join("Cargo.toml"), Some(&target), true);
            assert!(
                out.status.success(),
                "cargo {subcmd} --locked failed for {name}:\nSTDOUT:\n{}\nSTDERR:\n{}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            );
        }
    }

    let e2e1 = Command::new("ruby")
        .arg(gh_dir.join("test/e2e.rb"))
        .arg(work.join("gh_readonly"))
        .arg(work.join("gh"))
        .env("CARGO_TARGET_DIR", &target)
        .output()
        .expect("run gh_mcp test/e2e.rb");
    assert!(
        e2e1.status.success(),
        "gh_mcp test/e2e.rb failed:\nSTDOUT:\n{}\nSTDERR:\n{}",
        String::from_utf8_lossy(&e2e1.stdout),
        String::from_utf8_lossy(&e2e1.stderr)
    );

    let e2e2 = Command::new("ruby")
        .arg(gh_dir.join("test/e2e_git.rb"))
        .arg(work.join("gh_readonly"))
        .arg(work.join("gh"))
        .arg(work.join("gh_http"))
        .env("CARGO_TARGET_DIR", &target)
        .output()
        .expect("run gh_mcp test/e2e_git.rb");
    let _ = std::fs::remove_dir_all(&work);
    assert!(
        e2e2.status.success(),
        "gh_mcp test/e2e_git.rb failed:\nSTDOUT:\n{}\nSTDERR:\n{}",
        String::from_utf8_lossy(&e2e2.stdout),
        String::from_utf8_lossy(&e2e2.stderr)
    );
}
