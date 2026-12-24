use r2r_clap::emit::cargo_toml;
use r2r_clap::{emit_crate, emit_files, lockfile, read, ClapDomain};
use r2r_core::{CompilePolicy, DomainRegistry, InvariantSuite};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn clap_registry() -> DomainRegistry {
    let mut reg = DomainRegistry::new();
    reg.register(Box::new(ClapDomain)).expect("register clap");
    reg
}

fn shared_paths(crate_name: &str) -> (PathBuf, PathBuf) {
    let base = std::env::var_os("CARGO_TARGET_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| std::env::temp_dir().join("r2r-clap-smoke"));
    (base.join(format!("r2r-clap-{crate_name}-crate")), base.join("emitted-smoke"))
}

fn run_cargo_locked_offline_first(subcmd: &str, crate_dir: &Path, target_dir: &Path) -> Output {
    let run = |offline: bool| {
        let mut cmd = Command::new("cargo");
        cmd.arg(subcmd).arg("--locked");
        if offline { cmd.arg("--offline"); }
        cmd.arg("--target-dir").arg(target_dir)
            .current_dir(crate_dir)
            .env("RUSTFLAGS", "-Dwarnings")
            .output()
            .expect("spawn cargo")
    };
    let out = run(true);
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        if ["--offline", "no matching package named", "attempting to make an HTTP request", "failed to select a version", "cannot access the network"].iter().any(|p| stderr.contains(p)) {
            return run(false);
        }
    }
    out
}

fn build_and_test_crate(label: &str, bin_name: &str, src: &str) -> PathBuf {
    let reg = clap_registry();
    let unit = reg.check_unit(&format!("{label}.rbst"), src, &CompilePolicy::default(), &InvariantSuite::default_universal())
        .unwrap_or_else(|e| panic!("{label} failed check_unit: {e}"));
    assert!(unit.reflection.pure_dsl);
    let ir = read(&format!("{label}.rbst"), src).unwrap_or_else(|e| panic!("read {label}: {e}"));
    let (crate_dir, shared_target) = shared_paths(label);
    let pinned = emit_crate(&ir, &crate_dir).expect("emit_crate");
    assert!(pinned, "{label} must emit a pinned vetted Cargo.lock");
    let test_out = run_cargo_locked_offline_first("test", &crate_dir, &shared_target);
    assert!(test_out.status.success(), "{label} cargo test failed:\nstdout:\n{}\nstderr:\n{}", String::from_utf8_lossy(&test_out.stdout), String::from_utf8_lossy(&test_out.stderr));
    let build_out = run_cargo_locked_offline_first("build", &crate_dir, &shared_target);
    assert!(build_out.status.success(), "{label} cargo build failed:\n{}", String::from_utf8_lossy(&build_out.stderr));
    shared_target.join("debug").join(bin_name)
}

fn run_bin(bin: &Path, args: &[&str]) -> (i32, String, String) {
    let out = Command::new(bin).args(args).output().expect("run bin");
    (out.status.code().unwrap_or(-1), String::from_utf8_lossy(&out.stdout).into_owned(), String::from_utf8_lossy(&out.stderr).into_owned())
}

#[test]
fn flat_root_direct_short_h_e2e() {
    let src = r##"
cli "shflatdir", version: "0.1.0", about: "Direct short -h flat" do
  set :rust, :none
  set :parser, :direct
  args :HumanArgs do
    flag :human, short: "h", help: "Human readable sizes"
    flag :summarize, short: "s", help: "Display only a total"
  end
  run args: :HumanArgs do |human, summarize|
    "h=#{human} s=#{summarize}"
  end
  law :human_roundtrip do
    true
  end
end
"##;
    let bin = build_and_test_crate("shflatdir", "shflatdir", src);
    assert_eq!(run_bin(&bin, &["-h"]).1, "h=true s=false\n");
    assert_eq!(run_bin(&bin, &["-sh"]).1, "h=true s=true\n");
    assert_eq!(run_bin(&bin, &["-hs"]).1, "h=true s=true\n");
    let (code, help, err) = run_bin(&bin, &["--help"]);
    assert_eq!(code, 0, "stderr={err}");
    assert!(help.contains("      --help"), "expected long-only --help in:\n{help}");
    assert!(!help.contains("-h, --help"), "must not advertise -h, --help in:\n{help}");
}

#[test]
fn flat_root_clap_short_h_and_law_e2e() {
    let src = r##"
cli "shflatclap", version: "0.1.0", about: "Clap short -h flat" do
  set :rust, :none
  args :HumanArgs do
    flag :human, short: "h", help: "Human readable sizes"
    flag :summarize, short: "s", help: "Display only a total"
    arg :n, :i64, default: 1
  end
  run args: :HumanArgs do |human, summarize, n|
    "h=#{human} s=#{summarize} n=#{n}"
  end
  law :n_nonneg, forall: :HumanArgs do |human, summarize, n|
    (human || !human) && (summarize || !summarize) && n == n
  end
end
"##;
    let bin = build_and_test_crate("shflatclap", "shflatclap", src);
    assert_eq!(run_bin(&bin, &["-h", "42"]).1, "h=true s=false n=42\n");
    assert_eq!(run_bin(&bin, &["-sh", "7"]).1, "h=true s=true n=7\n");
    let (code, help, err) = run_bin(&bin, &["--help"]);
    assert_eq!(code, 0, "stderr={err}");
    assert!(help.contains("--help"), "expected --help in:\n{help}");
    assert!(!help.contains("-h, --help"), "must not advertise -h, --help in:\n{help}");
}

fn subcmd_short_h_src(direct: bool) -> String {
    let parser = if direct { "  set :parser, :direct\n" } else { "" };
    let name = if direct { "shsubdir" } else { "shsubclap" };
    format!(r##"
cli "{name}", version: "0.1.0", about: "Subcommand short -h" do
  set :rust, :none
{parser}  args :HumanArgs do
    flag :human, short: "h", help: "Human readable"
    flag :summarize, short: "s", help: "Summarize"
  end
  args :HostArgs do
    option :host, :string, short: "h", default: "localhost", help: "Target host"
    flag :silent, short: "s", help: "Silent"
  end
  args :PlainArgs do
    flag :verbose, short: "v", help: "Verbose"
  end
  command :du, args: :HumanArgs do
    run do |human, summarize|
      "du h=#{{human}} s=#{{summarize}}"
    end
  end
  command :void_h, args: :HumanArgs, effects: [:io] do
    run do |human, summarize|
      Io.puts("void h=#{{human}} s=#{{summarize}}")
    end
  end
  command :conn, args: :HostArgs do
    run do |host, silent|
      "conn host=#{{host}} s=#{{silent}}"
    end
  end
  command :plain, args: :PlainArgs do
    run do |verbose|
      "plain v=#{{verbose}}"
    end
  end
  command :ping do
    run do
      "pong"
    end
  end
  law :ok_law, forall: :HostArgs do |host, silent|
    host == host && (silent || !silent)
  end
end
"##)
}

fn assert_subcmd_short_h(bin: &Path) {
    // Top-level -h and --help still work.
    for f in ["-h", "--help"] {
        let (code, out, err) = run_bin(bin, &[f]);
        assert_eq!(code, 0, "top {f} failed: {err}");
        assert!(out.contains("du") && out.contains("conn") && out.contains("plain"), "top {f}:\n{out}");
    }
    // Subcommand with flag -h routes -h and -sh to user flag; --help prints subcommand help without -h, --help.
    assert_eq!(run_bin(bin, &["du", "-h"]).1, "du h=true s=false\n");
    assert_eq!(run_bin(bin, &["du", "-sh"]).1, "du h=true s=true\n");
    assert_eq!(run_bin(bin, &["void-h", "-sh"]).1, "void h=true s=true\n");
    let (du_code, du_help, du_err) = run_bin(bin, &["du", "--help"]);
    assert_eq!(du_code, 0, "du --help err={du_err}");
    assert!(du_help.contains("--help") && du_help.contains("--human"), "du --help:\n{du_help}");
    assert!(!du_help.contains("-h, --help"), "du --help must not list -h, --help:\n{du_help}");

    // Subcommand with option -h routes -h val, -hval, -sh val to user option.
    assert_eq!(run_bin(bin, &["conn", "-h", "db.local"]).1, "conn host=db.local s=false\n");
    assert_eq!(run_bin(bin, &["conn", "-hdb2.local"]).1, "conn host=db2.local s=false\n");
    assert_eq!(run_bin(bin, &["conn", "-sh", "db3.local"]).1, "conn host=db3.local s=true\n");
    let (c_code, c_help, c_err) = run_bin(bin, &["conn", "--help"]);
    assert_eq!(c_code, 0, "conn --help err={c_err}");
    assert!(c_help.contains("--help") && c_help.contains("--host"), "conn --help:\n{c_help}");
    assert!(!c_help.contains("-h, --help"), "conn --help must not list -h, --help:\n{c_help}");

    // Subcommands NOT claiming -h keep -h as help.
    let (p_code, p_help, p_err) = run_bin(bin, &["plain", "-h"]);
    assert_eq!(p_code, 0, "plain -h err={p_err}");
    assert!(p_help.contains("--verbose"), "plain -h:\n{p_help}");
    let (z_code, z_help, z_err) = run_bin(bin, &["ping", "-h"]);
    assert_eq!(z_code, 0, "ping -h err={z_err}");
    assert!(z_help.contains("--help"), "ping -h:\n{z_help}");
}

#[test]
fn subcommand_direct_and_clap_short_h_e2e() {
    let bin_direct = build_and_test_crate("shsubdir", "shsubdir", &subcmd_short_h_src(true));
    assert_subcmd_short_h(&bin_direct);
    let bin_clap = build_and_test_crate("shsubclap", "shsubclap", &subcmd_short_h_src(false));
    assert_subcmd_short_h(&bin_clap);
}

#[test]
fn short_v_still_refused_with_e_cli_short_reserved() {
    let src = r#"
cli "badv", version: "0.1.0" do
  args :P do
    flag :ver, short: "V"
  end
  command :hi do
    run do
      "hi"
    end
  end
end
"#;
    let err = read("badv.rbst", src).expect_err("short: V must still be refused");
    assert_eq!(err.diagnostics[0].code.as_deref(), Some("E-CLI-SHORT-RESERVED"));
}

#[test]
fn p2_runtime_dep_wiring_memchr_and_aho_corasick() {
    let base_src = r#"
cli "depprobe", version: "0.1.0" do
  set :rust, :none
  set :parser, :direct
  command :ok do
    run do
      "ok"
    end
  end
end
"#;
    let plain = read("depprobe.rbst", base_src).expect("read plain");
    assert!(!plain.uses_memchr());
    assert!(!plain.uses_aho_corasick());
    assert!(!cargo_toml(&plain).contains("aho-corasick"));

    for tag in ["bytes_scan", "str_fields"] {
        let mut ir = plain.clone();
        ir.stdlib_runtime.insert(tag.to_string());
        assert!(ir.uses_memchr(), "{tag} must enable uses_memchr()");
        assert!(!ir.uses_aho_corasick());
        let toml = cargo_toml(&ir);
        assert!(toml.contains("memchr = \"2\""), "{tag} missing memchr in:\n{toml}");
        assert!(!toml.contains("aho-corasick"), "{tag} must not pull aho-corasick:\n{toml}");
        let lock = lockfile::pin(&ir).expect("pinned lockfile");
        assert!(lock.contains("name = \"memchr\""), "{tag} lock missing memchr");
        assert!(!lock.contains("name = \"aho-corasick\""), "{tag} lock must not pull aho-corasick");
        let files = emit_files(&ir);
        assert!(files["src/main.rs"].contains("memchr::memchr"), "{tag} must trigger memchr find_byte emission");
    }

    let mut ac_ir = plain.clone();
    ac_ir.stdlib_runtime.insert("aho_corasick".to_string());
    assert!(ac_ir.uses_aho_corasick());
    let toml = cargo_toml(&ac_ir);
    assert!(toml.contains("aho-corasick = \"1\""), "missing aho-corasick in:\n{toml}");
    let lock = lockfile::pin(&ac_ir).expect("pinned lockfile");
    assert!(lock.contains("name = \"aho-corasick\""), "lock missing aho-corasick");
    assert!(lock.contains("name = \"memchr\""), "lock missing transitive memchr");
}
