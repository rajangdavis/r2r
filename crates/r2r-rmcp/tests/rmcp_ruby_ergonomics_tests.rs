use r2r_rmcp::emit::cargo::needs_regex;
use r2r_rmcp::{compile, emit_files};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

const SOURCE: &str = r##"
mcp "ruby_ergonomics",
    version: "0.1.0",
    description: "Ruby ergonomics smoke" do
  setting :region, env: "R2R_REGION", default: "us"

  params :RunParams do
    field :mode, :string
    field :n, :i64
  end

  tool :run, params: :RunParams, description: "Run", read_only: true do
    body do |mode, n|
      tag = case mode
      when "alpha", "beta" then "ab"
      else "other"
      end
      band = case n
      when 0
        "zero"
      when 1, 2
        "small"
      else
        "big"
      end
      sign = case n > 0
      when true then "pos"
      else "nonpos"
      end
      clean = mode.delete_prefix("#").delete_suffix("!")
      digits = mode.gsub(/[0-9]+/, "#")
      trimmed = mode.sub(/^#+/, "")
      has_digit = mode.match?(/[0-9]/)
      plain = mode.gsub("a", "b").sub("c", "d")
      "#{tag}:#{band}:#{sign}:#{clean}:#{digits}:#{trimmed}:#{has_digit}:#{plain}:#{setting(:region)}"
    end
  end

  transport :stdio
end
"##;

const MISSING_ELSE: &str = r##"
mcp "no_else", version: "0.1.0", description: "missing else" do
  setting :region, env: "R2R_REGION", default: "us"
  params :P do
    field :mode, :string
  end
  tool :t, params: :P, description: "t", read_only: true do
    body do |mode|
      out = case mode
      when "a" then "x"
      end
      "#{out}#{setting(:region)}"
    end
  end
  transport :stdio
end
"##;

fn tmp_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("r2r_rmcp_ruby_{tag}_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

fn write_emitted(dir: &Path, files: &std::collections::BTreeMap<String, String>) {
    for (rel, content) in files {
        let full = dir.join(rel);
        if let Some(parent) = full.parent() {
            std::fs::create_dir_all(parent).expect("create parent");
        }
        std::fs::write(&full, content).expect("write emitted file");
    }
}

fn run_cargo_test(dir: &Path) -> Output {
    let run = |offline: bool| {
        let mut cmd = Command::new("cargo");
        cmd.arg("test").arg("--locked");
        if offline {
            cmd.arg("--offline");
        }
        cmd.arg("--manifest-path").arg(dir.join("Cargo.toml"));
        cmd.env("CARGO_TARGET_DIR", dir.join("target"));
        cmd.env("RUSTFLAGS", "-Dwarnings");
        cmd.output().expect("cargo should run")
    };
    let out = run(true);
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr);
        if err.contains("--offline")
            || err.contains("no matching package named")
            || err.contains("attempting to make an HTTP request")
        {
            return run(false);
        }
    }
    out
}

#[test]
fn case_string_and_int_emit_rust_match() {
    let ir = compile("case.rbst", SOURCE).expect("source should compile");
    let files = emit_files(&ir);
    let main = &files["src/main.rs"];
    assert!(
        main.contains(r#""alpha" | "beta" =>"#),
        "string multi-value when arm missing:\n{main}"
    );
    assert!(main.contains("1 | 2 =>"), "int multi-value when arm missing:\n{main}");
    assert!(main.contains("_ =>"), "case else arm missing:\n{main}");
    assert!(main.contains("match &*mode"), "string case should match &str:\n{main}");
    assert!(main.contains("match n"), "int case should match the value:\n{main}");
    assert!(main.contains("match (n > 0)"), "bool case should match the predicate:\n{main}");
    assert!(main.contains("true =>"), "bool when arm missing:\n{main}");
}

#[test]
fn missing_else_is_refused() {
    let err = compile("no_else.rbst", MISSING_ELSE).expect_err("missing else must be refused");
    let msg = format!("{err}");
    assert!(msg.contains("E-BODY"), "expected E-BODY, got:\n{msg}");
    assert!(msg.contains("else"), "expected an else diagnostic, got:\n{msg}");
}

#[test]
fn delete_prefix_and_suffix_emit_strip_calls() {
    let ir = compile("case.rbst", SOURCE).expect("source should compile");
    let files = emit_files(&ir);
    let main = &files["src/main.rs"];
    assert!(main.contains("strip_prefix"), "delete_prefix lowering missing:\n{main}");
    assert!(main.contains("strip_suffix"), "delete_suffix lowering missing:\n{main}");
}

#[test]
fn regex_literals_intern_statics_and_need_regex() {
    let ir = compile("case.rbst", SOURCE).expect("source should compile");
    assert!(needs_regex(&ir), "body regexes must require the regex crate");
    assert_eq!(ir.body_regexes.len(), 3, "one interned static per distinct pattern");
    let files = emit_files(&ir);
    assert!(
        files["Cargo.toml"].contains(r#"regex = "1""#),
        "Cargo.toml must depend on regex:\n{}",
        files["Cargo.toml"]
    );
    assert!(files.contains_key("Cargo.lock"), "vetted Cargo.lock must be emitted");
    let main = &files["src/main.rs"];
    assert!(
        main.contains("std::sync::LazyLock<::regex::Regex>"),
        "body regex statics missing:\n{main}"
    );
    assert!(main.contains(".replace_all("), "gsub must use replace_all:\n{main}");
    assert!(main.contains(".replace("), "sub must use replace:\n{main}");
    assert!(main.contains(".is_match("), "match? must use is_match:\n{main}");
    assert!(main.contains("__RE_BODY_0"), "interned body names missing:\n{main}");
    assert!(main.contains(r#".replace("a", "b")"#), "literal gsub must still use replace:\n{main}");
    assert!(main.contains(".replacen("), "literal sub must still use replacen:\n{main}");
}

#[test]
fn generated_crate_compiles_locked_without_warnings() {
    let ir = compile("case.rbst", SOURCE).expect("source should compile");
    let files = emit_files(&ir);
    let dir = tmp_dir("smoke");
    write_emitted(&dir, &files);
    let out = run_cargo_test(&dir);
    assert!(
        out.status.success(),
        "cargo test --locked failed:\nSTDOUT:\n{}\nSTDERR:\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}
