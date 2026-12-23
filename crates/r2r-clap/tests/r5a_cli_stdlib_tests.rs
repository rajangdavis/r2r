use r2r_clap::{emit_crate, emit_files, read, ClapDomain};
use r2r_core::{CompilePolicy, Domain, DomainRegistry, Effect, InvariantSuite, Profiler};
use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};

static SEQ: AtomicU64 = AtomicU64::new(1);

fn temp_dir(label: &str) -> PathBuf {
    let n = SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("r2r-clap-r5a-{label}-{}-{n}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("mkdir");
    dir
}

fn shared_target_dir() -> PathBuf {
    std::env::var_os("CARGO_TARGET_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| std::env::temp_dir().join("r2r-clap-smoke"))
        .join("emitted-smoke")
}

fn clap_reg() -> DomainRegistry {
    let mut reg = DomainRegistry::new();
    reg.register(Box::new(ClapDomain)).expect("register");
    reg
}

#[test]
fn command_as_aliases_and_interactive_fs_io_proc_builds_and_runs() {
    let work = temp_dir("exec");
    let src = r##"
cli "r5aprobe", version: "0.1.0" do
  set :rust, :none

  args :WorkArgs do
    arg :dir, :string
  end

  command :db_migrate, as: "db:migrate", aliases: %w[dbm m], about: "Run db migrations", args: :WorkArgs, effects: [:io, :proc, :fallible] do
    run do |dir|
      a = Path.join(dir, "a.txt")
      b = Path.join(dir, "b.txt")
      Fs.write!(a, "payload")
      Fs.rename!(a, b)
      mt = Fs.mtime_ms!(b)
      Fs.remove_file!(b)
      tty = Io.tty?
      Io.flush
      line = Stdin.read_line!
      piped = Proc.run_stdin!("cat", [], "via-pipe")
      rc = Proc.exec_interactive!("true", [])
      "#{mt > 0}|#{tty}|#{line || ""}|#{piped}|#{rc}"
    end
  end
end
"##;
    let reg = clap_reg();
    reg.check_unit("r5aprobe.rbst", src, &CompilePolicy::default(), &InvariantSuite::default_universal())
        .expect("check_unit");
    let ir = read("r5aprobe.rbst", src).expect("read");
    assert_eq!(ir.commands[0].cli_name.as_deref(), Some("db:migrate"));
    assert_eq!(ir.commands[0].aliases, vec!["dbm".to_string(), "m".to_string()]);
    assert!(!ir.uses_crypto_aead_runtime);
    let roundtrip: r2r_clap::CliIr = serde_json::from_str(&serde_json::to_string(&ir).unwrap()).unwrap();
    assert_eq!(roundtrip, ir);

    let crate_dir = work.join("crate");
    let target_dir = shared_target_dir();
    let pinned = emit_crate(&ir, &crate_dir).expect("emit_crate");
    assert!(pinned, "non-crypto CLI must stay pinned");
    let main_rs = std::fs::read_to_string(crate_dir.join("src/main.rs")).unwrap();
    assert!(!main_rs.contains("unsafe"));
    assert!(main_rs.contains("name = \"db:migrate\""));
    assert!(main_rs.contains("visible_alias = \"dbm\""));

    let build = Command::new("cargo")
        .args(["build", "--locked", "--target-dir"])
        .arg(&target_dir)
        .current_dir(&crate_dir)
        .env("RUSTFLAGS", "-Dwarnings")
        .output()
        .expect("cargo build");
    assert!(build.status.success(), "cargo build failed:\n{}", String::from_utf8_lossy(&build.stderr));

    let bin = target_dir.join("debug").join("r5aprobe");
    let sub_work = work.join("sandbox");
    std::fs::create_dir_all(&sub_work).unwrap();
    let mut child = Command::new(&bin)
        .args(["db:migrate", sub_work.to_str().unwrap()])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn binary");
    child.stdin.as_mut().unwrap().write_all(b"hello-stdin\r\n").unwrap();
    let out = child.wait_with_output().unwrap();
    assert!(out.status.success(), "db:migrate failed: {}", String::from_utf8_lossy(&out.stderr));
    assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), "true|false|hello-stdin|via-pipe|0");

    let alias_out = Command::new(&bin)
        .args(["dbm", sub_work.to_str().unwrap()])
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert!(alias_out.status.success(), "alias dbm failed: {}", String::from_utf8_lossy(&alias_out.stderr));
    assert_eq!(String::from_utf8_lossy(&alias_out.stdout).trim(), "true|false||via-pipe|0");

    let old_name = Command::new(&bin).args(["db-migrate", sub_work.to_str().unwrap()]).output().unwrap();
    assert!(!old_name.status.success(), "overridden kebab name db-migrate must be rejected");
    let _ = std::fs::remove_dir_all(&work);
}

#[test]
fn direct_parser_handles_command_as_and_aliases() {
    let work = temp_dir("direct");
    let src = r#"
cli "r5adirect", version: "0.1.0" do
  set :rust, :none
  set :parser, :direct

  command :db_migrate, as: "db:migrate", aliases: %w[dbm], about: "Run db migrations" do
    run do
      "migrated"
    end
  end
end
"#;
    let ir = read("r5adirect.rbst", src).expect("read direct");
    let crate_dir = work.join("crate");
    let target_dir = shared_target_dir();
    assert!(emit_crate(&ir, &crate_dir).expect("emit"));
    let build = Command::new("cargo")
        .args(["build", "--locked", "--target-dir"])
        .arg(&target_dir)
        .current_dir(&crate_dir)
        .env("RUSTFLAGS", "-Dwarnings")
        .output()
        .expect("cargo build");
    assert!(build.status.success(), "direct build failed:\n{}", String::from_utf8_lossy(&build.stderr));
    let bin = target_dir.join("debug").join("r5adirect");
    let help = Command::new(&bin).arg("--help").output().unwrap();
    let help_s = String::from_utf8_lossy(&help.stdout);
    assert!(help_s.contains("db:migrate") && help_s.contains("dbm"), "help: {help_s}");
    let r1 = Command::new(&bin).arg("db:migrate").output().unwrap();
    assert!(r1.status.success() && String::from_utf8_lossy(&r1.stdout).trim() == "migrated");
    let r2 = Command::new(&bin).arg("dbm").output().unwrap();
    assert!(r2.status.success() && String::from_utf8_lossy(&r2.stdout).trim() == "migrated");
    let bad = Command::new(&bin).arg("db-migrate").output().unwrap();
    assert!(!bad.status.success());
    let _ = std::fs::remove_dir_all(&work);
}

#[test]
fn crypto_aead_emits_ring_base64_and_roundtrips_with_cargo() {
    let work = temp_dir("crypto");
    let src = r##"
cli "r5acrypto", version: "0.1.0" do
  set :rust, :none
  args :EncArgs do
    arg :key, :string
    arg :plain, :string
  end
  command :seal_open, as: "secret:seal", args: :EncArgs, effects: [:crypto, :fallible] do
    run do |key, plain|
      hx = Crypto.random_hex!(16)
      enc = Crypto.aes256_gcm_encrypt!(key, plain, "sokuryu-credentials-v1", "sokuryu:credentials:aes256gcm")
      dec = Crypto.aes256_gcm_decrypt!(key, enc, "sokuryu-credentials-v1", "sokuryu:credentials:aes256gcm")
      "#{hx.bytesize}|#{dec}"
    end
  end
end
"##;
    let mut profiler = Profiler::new("r5acrypto.rbst", src.len());
    let (refl, _) = ClapDomain.compile_emit("r5acrypto.rbst", src, &mut profiler).expect("compile_emit");
    let ep = refl.entrypoints.iter().find(|e| e.name == "seal_open").unwrap();
    assert!(ep.effects.contains(&Effect::Crypto) && ep.effects.contains(&Effect::Fallible));

    let ir = read("r5acrypto.rbst", src).expect("read crypto");
    assert!(ir.uses_crypto_aead_runtime);
    let files = emit_files(&ir);
    assert!(!files.contains_key("Cargo.lock"));
    let cargo = files.get("Cargo.toml").unwrap();
    assert!(cargo.contains(r#"ring = "0.17""#), "Cargo.toml:\n{cargo}");
    assert!(cargo.contains(r#"base64 = "0.22""#), "Cargo.toml:\n{cargo}");
    let main_rs = files.get("src/main.rs").unwrap();
    assert!(!main_rs.contains("unsafe"));
    for needle in ["r2r_crypto_random_hex(", "r2r_crypto_aes256_gcm_encrypt(", "r2r_crypto_aes256_gcm_decrypt("] {
        assert!(main_rs.contains(needle), "missing {needle}");
    }

    let crate_dir = work.join("crate");
    std::fs::create_dir_all(crate_dir.join("src")).unwrap();
    for (rel, body) in &files {
        std::fs::write(crate_dir.join(rel), body).unwrap();
    }
    let target_dir = shared_target_dir();
    let run_build = |offline: bool| {
        let mut cmd = Command::new("cargo");
        cmd.arg("build");
        if offline {
            cmd.arg("--offline");
        }
        cmd.arg("--target-dir")
            .arg(&target_dir)
            .current_dir(&crate_dir)
            .env("RUSTFLAGS", "-Dwarnings")
            .output()
            .expect("cargo build crypto")
    };
    let mut build = run_build(true);
    if !build.status.success() {
        let stderr = String::from_utf8_lossy(&build.stderr);
        if ["--offline", "no matching package named", "attempting to make an HTTP request", "failed to select a version", "cannot access the network"]
            .iter()
            .any(|p| stderr.contains(p))
        {
            build = run_build(false);
        }
    }
    assert!(build.status.success(), "crypto cargo build failed:\n{}", String::from_utf8_lossy(&build.stderr));
    let bin = target_dir.join("debug").join("r5acrypto");
    let ok = Command::new(&bin)
        .args(["secret:seal", "0123456789abcdef0123456789abcdef", "hello-aead"])
        .output()
        .unwrap();
    assert!(ok.status.success(), "crypto run failed: {}", String::from_utf8_lossy(&ok.stderr));
    assert_eq!(String::from_utf8_lossy(&ok.stdout).trim(), "32|hello-aead");
    let short_key = Command::new(&bin)
        .args(["secret:seal", "too-short", "hello-aead"])
        .output()
        .unwrap();
    assert!(!short_key.status.success());
    let _ = std::fs::remove_dir_all(&work);
}

#[test]
fn negative_command_names_aliases_and_stdlib_errors() {
    let bad_cases = [
        ("dup_as", r#"cli "a", version: "0.1.0" do command :one, as: "db:m" do run do "1" end end; command :two, as: "db:m" do run do "2" end end end"#, "E-CLI-DUPLICATE-COMMAND"),
        ("dup_alias", r#"cli "a", version: "0.1.0" do command :one, as: "db:m", aliases: %w[m] do run do "1" end end; command :two, as: "m" do run do "2" end end end"#, "E-CLI-DUPLICATE-COMMAND"),
        ("self_alias_dup", r#"cli "a", version: "0.1.0" do command :one, as: "db:m", aliases: %w[db:m] do run do "1" end end end"#, "E-CLI-DUPLICATE-COMMAND"),
        ("leading_colon", r#"cli "a", version: "0.1.0" do command :one, as: ":bad" do run do "1" end end end"#, "E-READER"),
        ("space_in_as", r#"cli "a", version: "0.1.0" do command :one, as: "a b" do run do "1" end end end"#, "E-READER"),
        ("empty_alias", r#"cli "a", version: "0.1.0" do command :one, aliases: [""] do run do "1" end end end"#, "E-READER"),
        ("rename_arity", r#"cli "a", version: "0.1.0" do command :one do run do Fs.rename!("a") end end end"#, "expects 2"),
        ("aead_arity", r#"cli "a", version: "0.1.0" do command :one do run do Crypto.aes256_gcm_encrypt!("k", "p", "s") end end end"#, "expects 4"),
        ("stdin_arity", r#"cli "a", version: "0.1.0" do command :one do run do Stdin.read_line!("x") end end end"#, "expects 0"),
        ("proc_arity", r#"cli "a", version: "0.1.0" do command :one do run do Proc.run_stdin!("cat", []) end end end"#, "expects 3"),
    ];
    for (label, src, needle) in bad_cases {
        let err = read("bad.rbst", src).expect_err(label);
        assert!(err.to_string().contains(needle), "{label}: expected `{needle}`, got `{err}`");
    }
    let reg = clap_reg();
    let missing_eff = r#"
cli "eff", version: "0.1.0" do
  command :one, effects: [:io, :fallible] do
    run do
      Crypto.random_hex!(8)
    end
  end
end
"#;
    let err = reg.check_unit("eff.rbst", missing_eff, &CompilePolicy::default(), &InvariantSuite::default_universal())
        .expect_err("undeclared crypto effect must fail");
    assert!(err.to_string().contains("crypto"), "got: {err}");
}
