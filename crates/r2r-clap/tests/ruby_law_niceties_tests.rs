use r2r_clap::{emit_crate, emit_files, read};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

static SEQ: AtomicU64 = AtomicU64::new(1);

fn scratch_dir(label: &str) -> PathBuf {
    let id = SEQ.fetch_add(1, Ordering::Relaxed);
    let base = std::env::var_os("CARGO_TARGET_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| std::env::temp_dir().join("r2r-clap-law-niceties"));
    let dir = base.join(format!("law-niceties-{label}-{}-{id}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("create scratch dir");
    dir
}

fn shared_target_dir() -> PathBuf {
    let base = std::env::var_os("CARGO_TARGET_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| std::env::temp_dir().join("r2r-clap-smoke"));
    base.join("emitted-smoke")
}

fn run_bin(bin: &Path, args: &[&str]) -> (i32, String, String) {
    let out = Command::new(bin)
        .args(args)
        .output()
        .unwrap_or_else(|e| panic!("failed to run {}: {e}", bin.display()));
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

const LAW_NICETIES_CLI: &str = r##"
cli "law_niceties_demo", version: "0.1.0", about: "Ruby niceties & law oracle CLI" do
  args :Input do
    option :x, :i64, optional: true, min: 0, max: 100, help: "optional bounded int"
    option :label, :string, optional: true, help: "optional label"
  end

  args :Seq do
    arg :xs, :i64_list, max_items: 8, help: "integer sequence"
  end

  args :Kv do
    arg :token, :string, pattern: "[a-z]{1,8}", help: "value token"
  end

  args :Pair do
    option :a, :i64, optional: true, min: 1, max: 50, help: "first positive"
    option :b, :i64, optional: true, min: 1, max: 50, help: "second positive"
  end

  helper :extract_upper, args: [:string], returns: :"string?" do |raw|
    raw[/key=(\w+)/, 1]&.upcase
  end

  helper :classify, args: [:string], returns: :string do |tag|
    out = "other"
    case tag
    when "alpha"
      out = "A"
    when "beta", "gamma"
      out = "BG"
    end
    out
  end

  command :summarize, args: :Input, about: "summarize optional input" do
    run do |x, label|
      return "none" if x.nil?
      parts = []
      parts << "x=#{x}"
      parts << "even=#{x.even?}"
      parts << "tag=#{classify(label&.strip.unwrap_or("none"))}"
      i = 0
      ticks = 0
      until i >= 3
        i += 1
        next if i == 2
        ticks += 1
      end
      parts << "ticks=#{ticks}"
      parts.join("|")
    end
  end

  command :parse_kv, args: :Kv, about: "parse key=token via regex capture" do
    run do |token|
      s = "key=#{token}"
      m = extract_upper(s)
      return "miss" if m.nil?
      m
    end
  end

  law :opt_implication, forall: :Input, cases: 32 do |x|
    x.nil? || x.between?(0, 100)
  end

  law :guard_return, forall: :Input, cases: 32 do |x|
    return true if x.nil?
    x >= 0
  end

  law :pair_short_circuit, forall: :Pair, cases: 32 do |a, b|
    a.nil? || b.nil? || (a + b >= 2)
  end

  law :prefix_sums_monotonic, forall: :Seq, cases: 32 do |xs|
    non_neg = xs.select { |v| v.between?(0, 1000) }
    sums = []
    acc = 0
    non_neg.each do |v|
      acc += v
      sums << acc
    end
    sums.each_cons(2).all? { |a, b| a <= b }
  end

  law :all_non_neg_none_neg, forall: :Seq, cases: 32 do |xs|
    xs.none? { |v| v < 0 } == xs.all? { |v| v >= 0 }
  end

  law :regex_capture_roundtrip, forall: :Kv, cases: 32 do |token|
    s = "key=#{token}"
    m = s[/key=(\w+)/, 1]
    return false if m.nil?
    up = s[/key=(\w+)/, 1]&.upcase
    return false unless up.present?
    m == token && up == token.upcase
  end

  law :zip_and_aggregates, forall: :Seq, cases: 32 do |xs|
    small = xs.select { |v| v.between?(-1000, 1000) }
    doubled = small.map { |v| v * 2 }
    small.zip(doubled).all? { |a, b| b == a * 2 } && doubled.sum == small.sum * 2
  end

  law :sorted_monotonic, forall: :Seq, cases: 32 do |xs|
    xs.sort.each_cons(2).all? { |a, b| a <= b }
  end
end
"##;

#[test]
fn clap_laws_with_ruby_niceties_compile_pass_proptest_and_run_cli() {
    let ir = read("law_niceties.rbst", LAW_NICETIES_CLI).expect("read law niceties CLI");
    assert_eq!(ir.laws.len(), 8);
    let files = emit_files(&ir);
    let main_rs = files.get("src/main.rs").expect("src/main.rs");
    assert!(main_rs.contains("return Ok(true);"), "law guard must wrap return in Ok: {main_rs}");
    assert!(main_rs.contains("return Ok(false);"), "law false guard must wrap return in Ok: {main_rs}");
    assert!(main_rs.contains("use regex::Regex;"), "law regex must pull in regex crate: {main_rs}");

    let crate_dir = scratch_dir("pass");
    let target_dir = shared_target_dir();
    let pinned = emit_crate(&ir, &crate_dir).expect("emit_crate");
    assert!(pinned, "emitted crate must pin vetted Cargo.lock");

    let test_out = Command::new("cargo")
        .args(["test", "--locked", "--target-dir"])
        .arg(&target_dir)
        .current_dir(&crate_dir)
        .env("RUSTFLAGS", "-Dwarnings")
        .output()
        .expect("spawn cargo test");
    assert!(
        test_out.status.success(),
        "cargo test --locked failed:\n--- stdout ---\n{}\n--- stderr ---\n{}",
        String::from_utf8_lossy(&test_out.stdout),
        String::from_utf8_lossy(&test_out.stderr),
    );
    let test_stdout = String::from_utf8_lossy(&test_out.stdout);
    for law_name in [
        "opt_implication",
        "guard_return",
        "pair_short_circuit",
        "prefix_sums_monotonic",
        "all_non_neg_none_neg",
        "regex_capture_roundtrip",
        "zip_and_aggregates",
        "sorted_monotonic",
    ] {
        assert!(
            test_stdout.contains(&format!("test laws::{law_name} ... ok")),
            "missing passing law {law_name} in stdout:\n{test_stdout}"
        );
    }

    let build_out = Command::new("cargo")
        .args(["build", "--locked", "--target-dir"])
        .arg(&target_dir)
        .current_dir(&crate_dir)
        .env("RUSTFLAGS", "-Dwarnings")
        .output()
        .expect("spawn cargo build");
    assert!(
        build_out.status.success(),
        "cargo build --locked failed:\n{}\n{}",
        String::from_utf8_lossy(&build_out.stdout),
        String::from_utf8_lossy(&build_out.stderr),
    );

    let bin = target_dir.join("debug").join("law_niceties_demo");
    let (c1, out1, err1) = run_bin(&bin, &["summarize", "--x", "12", "--label", " beta "]);
    assert_eq!(c1, 0, "stderr: {err1}");
    assert_eq!(out1.trim(), "x=12|even=true|tag=BG|ticks=2");
    let (c2, out2, err2) = run_bin(&bin, &["summarize"]);
    assert_eq!(c2, 0, "stderr: {err2}");
    assert_eq!(out2.trim(), "none");
    let (c3, out3, err3) = run_bin(&bin, &["parse-kv", "hello"]);
    assert_eq!(c3, 0, "stderr: {err3}");
    assert_eq!(out3.trim(), "HELLO");
    let _ = std::fs::remove_dir_all(&crate_dir);
}

#[test]
fn falsified_guard_return_law_actually_fails_under_proptest() {
    let bad_cli = r##"
cli "bad_law_demo", version: "0.1.0" do
  args :Input do
    option :x, :i64, optional: true, min: 0, max: 100, help: "opt int"
  end
  command :noop do
    run do
      "ok"
    end
  end
  law :always_false_guard, forall: :Input, cases: 16 do |x|
    return false if x.nil?
    x < 0
  end
end
"##;
    let ir = read("bad_law.rbst", bad_cli).expect("read falsified law CLI");
    let crate_dir = scratch_dir("fail");
    let target_dir = shared_target_dir();
    assert!(emit_crate(&ir, &crate_dir).expect("emit_crate"));
    let test_out = Command::new("cargo")
        .args(["test", "--locked", "--target-dir"])
        .arg(&target_dir)
        .current_dir(&crate_dir)
        .env("RUSTFLAGS", "-Dwarnings")
        .output()
        .expect("spawn cargo test");
    assert!(!test_out.status.success(), "falsified law must fail proptest");
    let stdout = String::from_utf8_lossy(&test_out.stdout);
    assert!(
        stdout.contains("test laws::always_false_guard ... FAILED"),
        "expected laws::always_false_guard to fail:\n{stdout}"
    );
    let _ = std::fs::remove_dir_all(&crate_dir);
}
