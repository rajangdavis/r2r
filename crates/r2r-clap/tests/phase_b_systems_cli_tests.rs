use r2r_clap::emit::cargo_toml;
use r2r_clap::{emit_crate, emit_files, read, ClapDomain};
use r2r_core::{CompilePolicy, DomainRegistry, InvariantSuite};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};

fn clap_registry() -> DomainRegistry {
    let mut reg = DomainRegistry::new();
    reg.register(Box::new(ClapDomain)).expect("register clap");
    reg
}

fn fresh_dir(label: &str) -> PathBuf {
    static N: AtomicU64 = AtomicU64::new(0);
    let id = N.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("r2r-clap-phase-b-{label}-{}-{id}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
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

fn build_and_test(label: &str, bin_name: &str, src: &str) -> (PathBuf, String, String) {
    let reg = clap_registry();
    let unit = reg.check_unit(&format!("{label}.rbst"), src, &CompilePolicy::default(), &InvariantSuite::default_universal())
        .unwrap_or_else(|e| panic!("{label} check_unit failed: {e}"));
    assert!(unit.reflection.pure_dsl);
    let ir = read(&format!("{label}.rbst"), src).unwrap_or_else(|e| panic!("read {label}: {e}"));
    let toml = cargo_toml(&ir);
    let main_rs = emit_files(&ir).into_iter().find(|(p, _)| p == "src/main.rs").map(|(_, c)| c).unwrap_or_default();
    let (crate_dir, shared_target) = shared_paths(label);
    let pinned = emit_crate(&ir, &crate_dir).expect("emit_crate");
    assert!(pinned, "{label} must emit pinned vetted Cargo.lock");
    let test_out = run_cargo_locked_offline_first("test", &crate_dir, &shared_target);
    assert!(test_out.status.success(), "{label} cargo test failed:\nstdout:\n{}\nstderr:\n{}", String::from_utf8_lossy(&test_out.stdout), String::from_utf8_lossy(&test_out.stderr));
    let build_out = run_cargo_locked_offline_first("build", &crate_dir, &shared_target);
    assert!(build_out.status.success(), "{label} cargo build failed:\n{}", String::from_utf8_lossy(&build_out.stderr));
    (shared_target.join("debug").join(bin_name), toml, main_rs)
}

fn run_bin(bin: &Path, args: &[&str]) -> (i32, String, String) {
    let out = Command::new(bin).args(args).output().expect("run bin");
    (out.status.code().unwrap_or(-1), String::from_utf8_lossy(&out.stdout).into_owned(), String::from_utf8_lossy(&out.stderr).into_owned())
}

#[test]
fn phase_b_mini_grep_string_matcher_bytes_par_walk_and_short_h_e2e() {
    let src = r##"
cli "pb_grep", version: "0.1.0", about: "Mini pure-rbst grep" do
  set :rust, :none
  set :parser, :direct

  args :GrepArgs do
    flag :no_filename, short: "h", help: "Suppress filename prefix"
    flag :ignore_case, short: "i", help: "ASCII case-insensitive match"
    option :pattern, :string, short: "e", default: "error", help: "Comma-separated literals"
    arg :root, :string, help: "Root directory"
  end

  helper :has_nul?, args: [:string], returns: :bool do |path|
    found = false
    File.each_chunk!(path, 16) do |chunk|
      if chunk.contains_byte?(0)
        found = true
        break
      end
    end
    found
  end

  helper :scan_file, args: [:string, :StringMatcher, :bool], returns: :i64 do |path, matcher, no_fn|
    return 0 if has_nul?(path)
    hits = 0
    File.each_line!(path) do |line|
      next if line.getbyte(0) == 35
      if matcher.match?(line)
        hits += 1
        if no_fn
          Io.puts(line)
        else
          Io.puts("#{path}:#{line}")
        end
      end
    end
    hits
  end

  run args: :GrepArgs do |no_filename, ignore_case, pattern, root|
    pats = pattern.split(",")
    matcher = StringMatcher.new!(pats, ignore_case: ignore_case)
    Io.buffered do
      Par.walk!(root, 2) do |e|
        next unless e.is_file?
        scan_file(e.path, matcher, no_filename)
      end
    end
  end
end
"##;
    let (bin, toml, main_rs) = build_and_test("pb-grep", "pb_grep", src);
    assert!(toml.contains("aho-corasick = \"1\""), "missing aho-corasick dep: {toml}");
    assert!(toml.contains("memchr = \"2\""), "missing memchr dep: {toml}");
    assert!(!toml.contains("regex ="), "mini grep without regex must not pull regex crate: {toml}");
    assert!(main_rs.contains("let e: &R2rFsEntry = __r2r_entry;"), "Par.walk! must borrow R2rFsEntry");
    assert!(!main_rs.contains("e.path.clone()"), "scan_file(e.path, ...) must not clone path");

    let dir = fresh_dir("grep");
    fs::write(dir.join("a.log"), "# ERROR comment\nERROR disk full\nok line\nWARN slow\n").unwrap();
    fs::write(dir.join("bin.dat"), b"ERROR\x00binary\n").unwrap();
    let (code, out, err) = run_bin(&bin, &["-h", "-i", "-e", "error,warn", dir.to_str().unwrap()]);
    assert_eq!(code, 0, "stderr={err}");
    let mut lines: Vec<&str> = out.lines().collect();
    lines.sort();
    assert_eq!(lines, vec!["ERROR disk full", "WARN slow"]);
    let (hcode, hout, _) = run_bin(&bin, &["--help"]);
    assert_eq!(hcode, 0);
    assert!(hout.contains("      --help") && !hout.contains("-h, --help"), "help={hout}");
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn phase_b_p4_json_streaming_and_p2_nth_field_bytes_rebind_e2e() {
    let src = r##"
cli "pb_pipe", version: "0.1.0", about: "Phase B P4 JSON + P2 nth_field + Par.walk_entries! stream" do
  set :rust, :none
  set :parser, :direct

  args :PipeArgs do
    option :json_file, :string, short: "j", help: "JSON entries file"
    option :tsv_file, :string, short: "t", help: "TSV file"
    option :dir_root, :string, short: "d", help: "Directory to sum bytes"
  end

  helper :append_tag, args: [:Bytes, :string], returns: :Bytes do |buf, tag|
    out = buf
    out.append(tag)
    out
  end

  run args: :PipeArgs do |json_file, tsv_file, dir_root|
    raw = Fs.read!(json_file)
    Io.buffered do
      Io.print("{")
      first = true
      JSON.each_element!(raw) do |elem|
        k = JSON.extract_path!(elem, ["key"], true)
        v = JSON.extract_path!(elem, ["value"], false)
        Io.print(",") unless first
        first = false
        JSON.write_escaped!(k)
        Io.print(":")
        JSON.write_compact_raw!(v)
      end
      Io.puts("}")

      sum = 0.0
      File.each_line!(tsv_file) do |line|
        if (line.nth_field(0, ",") || "") == "hit"
          sum += (line.nth_field(2, ",") || "").to_f
        end
      end

      total_bytes = 0
      Par.walk_entries!(dir_root, 2, stat: true) do |e|
        total_bytes += e.size if e.is_file?
      end

      decoded = Base64.decode!("aGk=")
      tagged = append_tag(decoded, "!")
      Io.puts("#{sum}|#{total_bytes}|#{tagged.to_utf8!}")
    end
  end
end
"##;
    let (bin, toml, main_rs) = build_and_test("pb-pipe", "pb_pipe", src);
    assert!(toml.contains("memchr = \"2\""), "missing memchr dep: {toml}");
    assert!(!toml.contains("aho-corasick"), "must not pull aho-corasick when unused: {toml}");
    assert!(main_rs.contains("R2rParWalkEntriesStream::new") && main_rs.contains(", false)?"), "stat-only Par.walk_entries! must elide need_path");

    let dir = fresh_dir("pipe");
    let jf = dir.join("entries.json");
    let tf = dir.join("data.csv");
    let sub = dir.join("tree");
    fs::create_dir_all(&sub).unwrap();
    fs::write(&jf, r#"[{"key":"a","value":[1, 2]},{"key":"b","value":{"x":true}}]"#).unwrap();
    fs::write(&tf, "hit,ignored,12.5,extra\nmiss,x,99.0\nhit,y,7.5,z\n").unwrap();
    fs::write(sub.join("f1.txt"), "12345").unwrap();
    fs::write(sub.join("f2.txt"), "6789012").unwrap();
    let (code, out, err) = run_bin(&bin, &["-j", jf.to_str().unwrap(), "-t", tf.to_str().unwrap(), "-d", sub.to_str().unwrap()]);
    assert_eq!(code, 0, "stderr={err}");
    let lines: Vec<&str> = out.lines().collect();
    assert_eq!(lines, vec![r#"{"a":[1,2],"b":{"x":true}}"#, "20|12|hi!"]);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn review_regression_signature_only_string_matcher_injects_aho_corasick_tag() {
    let src = r##"
cli "sig_ac", version: "0.1.0", about: "Signature-only StringMatcher tag test" do
  set :rust, :none
  set :parser, :direct
  struct :Holder do
    field :m, :StringMatcher
  end
  command :ping, about: "Ping" do
    run do
      "ok"
    end
  end
end
"##;
    let ir = read("sig_ac.rbst", src).expect("read sig_ac");
    assert!(ir.uses_aho_corasick(), "struct field :StringMatcher must inject aho_corasick tag");
    let toml = cargo_toml(&ir);
    assert!(toml.contains("aho-corasick = \"1\""), "missing aho-corasick dep: {toml}");
    let main_rs = emit_files(&ir).into_iter().find(|(p, _)| p == "src/main.rs").map(|(_, c)| c).unwrap_or_default();
    assert!(main_rs.contains("type R2rStringMatcher = aho_corasick::AhoCorasick;"), "missing typedef in main.rs");
}
