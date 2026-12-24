use r2r_clap::emit::{cargo_toml, main_rs};
use r2r_clap::{emit_crate, lockfile, read, ClapDomain};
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
    let main_code = std::fs::read_to_string(crate_dir.join("src/main.rs")).expect("read main.rs");
    assert!(!main_code.contains("unsafe"), "{label} emitted unsafe");
    let test_out = run_cargo_locked_offline_first("test", &crate_dir, &shared_target);
    assert!(test_out.status.success(), "{label} cargo test failed:\nstdout:\n{}\nstderr:\n{}", String::from_utf8_lossy(&test_out.stdout), String::from_utf8_lossy(&test_out.stderr));
    let build_out = run_cargo_locked_offline_first("build", &crate_dir, &shared_target);
    assert!(build_out.status.success(), "{label} cargo build failed:\n{}", String::from_utf8_lossy(&build_out.stderr));
    shared_target.join("debug").join(bin_name)
}

fn flat_search_src(direct: bool) -> String {
    let parser_line = if direct { "  set :parser, :direct\n" } else { "" };
    let name = if direct { "flatdirect" } else { "flatclap" };
    format!(r##"
cli "{name}", version: "0.3.0", about: "Flat root search oracle" do
  set :rust, :none
{parser_line}  args :SearchArgs do
    flag :verbose, short: "v", count: true, help: "Increase verbosity"
    flag :ignore_case, short: "i", help: "Case insensitive"
    arg :pattern, :string, optional: true, help: "Search pattern"
    arg :paths, :string_list, optional: true, help: "Files to search"
  end

  run args: :SearchArgs, effects: [:io] do |verbose, ignore_case, pattern, paths|
    pat = pattern || "<none>"
    ps = paths || []
    Io.puts("v=#{{verbose}} i=#{{ignore_case}} pat=#{{pat}} paths=#{{ps.join(",")}}")
  end
end
"##)
}

fn assert_flat_search_behavior(bin: &Path, bin_name: &str) {
    let run_cli = |args: &[&str]| Command::new(bin).args(args).output().expect("spawn flat binary");

    // Single -v + pattern + multiple variadic positional paths, void streaming (NO extra blank line)
    let r1 = run_cli(&["-v", "needle", "a.txt", "b.txt"]);
    assert!(r1.status.success(), "{}", String::from_utf8_lossy(&r1.stderr));
    assert_eq!(String::from_utf8_lossy(&r1.stdout), "v=1 i=false pat=needle paths=a.txt,b.txt\n");

    // Clustered -vvv and -ivv
    let r2 = run_cli(&["-vvv", "foo"]);
    assert!(r2.status.success(), "{}", String::from_utf8_lossy(&r2.stderr));
    assert_eq!(String::from_utf8_lossy(&r2.stdout), "v=3 i=false pat=foo paths=\n");

    let r3 = run_cli(&["-ivv", "foo", "x.rs"]);
    assert!(r3.status.success(), "{}", String::from_utf8_lossy(&r3.stderr));
    assert_eq!(String::from_utf8_lossy(&r3.stdout), "v=2 i=true pat=foo paths=x.rs\n");

    // Repeated long --verbose --verbose
    let r4 = run_cli(&["--verbose", "--verbose", "bar"]);
    assert!(r4.status.success(), "{}", String::from_utf8_lossy(&r4.stderr));
    assert_eq!(String::from_utf8_lossy(&r4.stdout), "v=2 i=false pat=bar paths=\n");

    // `--` end-of-options passing `-literal-pattern` and `-V` / `-h` as positional values
    let r5 = run_cli(&["-v", "--", "-literal-pattern", "-file.txt"]);
    assert!(r5.status.success(), "{}", String::from_utf8_lossy(&r5.stderr));
    assert_eq!(String::from_utf8_lossy(&r5.stdout), "v=1 i=false pat=-literal-pattern paths=-file.txt\n");

    let r6 = run_cli(&["--", "-V", "-h"]);
    assert!(r6.status.success(), "{}", String::from_utf8_lossy(&r6.stderr));
    assert_eq!(String::from_utf8_lossy(&r6.stdout), "v=0 i=false pat=-V paths=-h\n");

    // Zero positional args (both optional pattern and optional variadic paths omitted)
    let r0 = run_cli(&[]);
    assert!(r0.status.success(), "{}", String::from_utf8_lossy(&r0.stderr));
    assert_eq!(String::from_utf8_lossy(&r0.stdout), "v=0 i=false pat=<none> paths=\n");

    // -V / --version and -h / --help
    for flag in ["-V", "--version"] {
        let v = run_cli(&[flag]);
        assert_eq!(v.status.code(), Some(0), "flag {flag} failed");
        assert_eq!(String::from_utf8_lossy(&v.stdout).trim(), format!("{bin_name} 0.3.0"));
    }
    for flag in ["-h", "--help"] {
        let h = run_cli(&[flag]);
        assert_eq!(h.status.code(), Some(0), "flag {flag} failed");
        let hs = String::from_utf8_lossy(&h.stdout);
        assert!(hs.contains("--verbose") && hs.contains("--ignore-case") && hs.contains("PATTERN") && hs.contains("PATHS"), "help for {flag}:\n{hs}");
    }

    // Unknown flag exits 2
    assert_eq!(run_cli(&["-z"]).status.code(), Some(2));
}

#[test]
fn flat_root_cli_direct_mode_e2e() {
    let src = flat_search_src(true);
    let ir = read("flatdirect.rbst", &src).expect("parse flatdirect");
    assert!(ir.root_command.is_some());
    assert!(ir.commands.is_empty());
    assert!(ir.root_command.as_ref().unwrap().returns_unit);
    assert!(ir.direct_parser);
    let bin = build_and_test_crate("flatdirect", "flatdirect", &src);
    assert_flat_search_behavior(&bin, "flatdirect");
}

#[test]
fn flat_root_cli_clap_mode_e2e() {
    let src = flat_search_src(false);
    let ir = read("flatclap.rbst", &src).expect("parse flatclap");
    assert!(ir.root_command.is_some());
    assert!(ir.root_command.as_ref().unwrap().returns_unit);
    assert!(!ir.direct_parser);
    let emitted_main = main_rs(&ir);
    assert!(emitted_main.contains("use clap::{Args, Parser};"), "unexpected clap imports:\n{emitted_main}");
    assert!(!emitted_main.contains("derive(Subcommand)") && !emitted_main.contains(", Subcommand}"), "flat root clap CLI must not import/derive Subcommand");
    let bin = build_and_test_crate("flatclap", "flatclap", &src);
    assert_flat_search_behavior(&bin, "flatclap");
}

#[test]
fn flat_root_zero_arg_and_subcommand_void_streaming_e2e() {
    let zero_src = r#"
cli "flat0", version: "0.1.0" do
  set :rust, :none
  set :parser, :direct
  run do
    "hello-root"
  end
end
"#;
    let bin0 = build_and_test_crate("flat0", "flat0", zero_src);
    let out0 = Command::new(&bin0).output().expect("spawn flat0");
    assert_eq!(String::from_utf8_lossy(&out0.stdout), "hello-root\n");
    let j0 = Command::new(&bin0).arg("--json").output().expect("spawn flat0 --json");
    assert_eq!(String::from_utf8_lossy(&j0.stdout).trim(), "{\"ok\":true,\"output\":\"hello-root\"}");
    assert_eq!(Command::new(&bin0).arg("--version").output().expect("ver").status.code(), Some(0));
    assert_eq!(Command::new(&bin0).arg("extra").output().expect("extra").status.code(), Some(2));

    // Subcommand CLI mixing void streaming `Type::Unit` and String-returning commands (both modes)
    for (label, direct) in [("subvoid_direct", true), ("subvoid_clap", false)] {
        let parser_line = if direct { "  set :parser, :direct\n" } else { "" };
        let src = format!(r##"
cli "{label}", version: "0.1.0" do
  set :rust, :none
{parser_line}  args :Msg do
    arg :text, :string
  end
  command :stream, args: :Msg, effects: [:io] do
    run do |text|
      Io.puts("line1:#{{text}}")
      Io.puts("line2:#{{text}}")
    end
  end
  command :echo, args: :Msg do
    run do |text|
      "echo:#{{text}}"
    end
  end
end
"##);
        let ir = read(&format!("{label}.rbst"), &src).expect("parse subvoid");
        assert!(ir.commands[0].returns_unit);
        assert!(!ir.commands[1].returns_unit);
        let bin = build_and_test_crate(label, label, &src);
        let s_out = Command::new(&bin).args(["stream", "ok"]).output().expect("stream");
        assert!(s_out.status.success(), "{}", String::from_utf8_lossy(&s_out.stderr));
        assert_eq!(String::from_utf8_lossy(&s_out.stdout), "line1:ok\nline2:ok\n");
        let e_out = Command::new(&bin).args(["echo", "ok"]).output().expect("echo");
        assert_eq!(String::from_utf8_lossy(&e_out.stdout), "echo:ok\n");
        let j_out = Command::new(&bin).args(["--json", "echo", "ok"]).output().expect("echo --json");
        assert_eq!(String::from_utf8_lossy(&j_out.stdout).trim(), "{\"ok\":true,\"output\":\"echo:ok\"}");
    }
}

#[test]
fn flat_root_negative_compile_errors() {
    // 1. Mixing top-level `run` and `command`
    let mixed = r#"
cli "badmix", version: "0.1.0" do
  run do
    "root"
  end
  command :sub do
    run do
      "sub"
    end
  end
end
"#;
    let err = read("badmix.rbst", mixed).expect_err("mixed root + command must fail");
    assert!(err.to_string().contains("E-CLI-MIXED-ROOT-AND-SUBCOMMAND"), "got: {err}");

    // 2. Duplicate top-level `run`
    let dup = r#"
cli "baddup", version: "0.1.0" do
  run do
    "one"
  end
  run do
    "two"
  end
end
"#;
    let err = read("baddup.rbst", dup).expect_err("duplicate top-level run must fail");
    assert!(err.to_string().contains("E-CLI-DUPLICATE-ROOT-RUN"), "got: {err}");

    // 3. Non-final variadic positional `arg`
    let non_final_list = r##"
cli "badpos", version: "0.1.0" do
  args :Bad do
    arg :paths, :string_list, optional: true
    arg :tail, :string, optional: true
  end
  run args: :Bad do |paths, tail|
    "#{(paths || []).len}:#{tail || ""}"
  end
end
"##;
    let err = read("badpos.rbst", non_final_list).expect_err("non-final list positional must fail");
    assert!(err.to_string().contains("E-CLI-POSITIONAL-ORDER"), "got: {err}");
    assert!(err.to_string().contains("is a list"), "got: {err}");

    // 4. Optional positional before required positional still fails
    let opt_before_req = r##"
cli "badopt", version: "0.1.0" do
  args :Bad do
    arg :a, :string, optional: true
    arg :b, :string
  end
  run args: :Bad do |a, b|
    "#{a || ""}:#{b}"
  end
end
"##;
    let err = read("badopt.rbst", opt_before_req).expect_err("optional before required must fail");
    assert!(err.to_string().contains("E-CLI-POSITIONAL-ORDER"), "got: {err}");

    // 5. Top-level `run` returning non-String non-Unit (i64) still reports string error
    let bad_ret = r#"
cli "badret", version: "0.1.0" do
  run do
    1 + 2
  end
end
"#;
    let err = read("badret.rbst", bad_ret).expect_err("i64 return must fail");
    assert!(err.to_string().contains("body must return a string, got i64"), "got: {err}");
}

#[test]
fn runtime_regex_dep_gating_unit() {
    let base_src = r#"
cli "regate", version: "0.1.0" do
  set :rust, :none
  set :parser, :direct
  run do
    "ok"
  end
end
"#;
    let base_ir = read("regate.rbst", base_src).expect("parse regate");
    assert!(!base_ir.uses_runtime_regex());
    let base_toml = cargo_toml(&base_ir);
    assert!(!base_toml.contains("regex"), "direct CLI without regex must not depend on regex:\n{base_toml}");
    let base_lock = lockfile::pin(&base_ir).expect("pin base_ir");
    assert!(!base_lock.contains("name = \"regex\""), "direct CLI lockfile must not include regex");

    // Runtime `runtime_regex` tag -> `[dependencies]` + Cargo.lock, NO unused LazyLock import
    let mut rt_ir = base_ir.clone();
    rt_ir.stdlib_runtime.insert("runtime_regex".to_string());
    assert!(rt_ir.uses_runtime_regex());
    let rt_toml = cargo_toml(&rt_ir);
    let (deps_part, dev_part) = rt_toml.split_once("[dev-dependencies]").unwrap_or((&rt_toml, ""));
    assert!(deps_part.contains("regex = \"1\""), "missing regex in [dependencies]:\n{rt_toml}");
    assert!(!dev_part.contains("regex = \"1\""), "regex should not be duplicated in [dev-dependencies]:\n{rt_toml}");
    let rt_lock = lockfile::pin(&rt_ir).expect("pin rt_ir");
    assert!(rt_lock.contains("name = \"regex\""), "missing regex in Cargo.lock");
    let rt_main = main_rs(&rt_ir);
    assert!(!rt_main.contains("use std::sync::LazyLock;"), "must not emit unused LazyLock import when regexes is empty");
    assert!(!rt_main.contains("use regex::Regex;"), "must not emit unused Regex import when regexes is empty");

    // Law-only `runtime_regex` tag -> `[dev-dependencies]` + Cargo.lock
    let mut law_ir = base_ir;
    law_ir.law_stdlib_runtime.insert("runtime_regex".to_string());
    assert!(law_ir.uses_runtime_regex());
    let law_toml = cargo_toml(&law_ir);
    let (deps_part, dev_part) = law_toml.split_once("[dev-dependencies]").expect("expected [dev-dependencies]");
    assert!(!deps_part.contains("regex = \"1\""), "law-only runtime_regex must not be in [dependencies]:\n{law_toml}");
    assert!(dev_part.contains("regex = \"1\""), "law-only runtime_regex must be in [dev-dependencies]:\n{law_toml}");
    let law_lock = lockfile::pin(&law_ir).expect("pin law_ir");
    assert!(law_lock.contains("name = \"regex\""), "law-only runtime_regex must pin regex in Cargo.lock");
}
