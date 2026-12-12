#![forbid(unsafe_code)]

//! End-to-end coverage for Ruby case/when lowering in Zero-Core specs:
//! integer, multi-pattern, bool, and declared-enum subjects compile to
//! warning-free Rust, agree with the Tier-0 evaluator, and fail closed with
//! E-ZERO-CASE when the subject is non-exhaustive without an else branch.

use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

use r2r_core::Domain;
use r2r_ir::{eval_fn, EvalConfig, IrValue};
use r2r_zero_dsl::{compile, emit_via_ir, lower_to_ir, ZeroCoreDomain};

const CASE_SPEC: &str = r#"
core "case_when", version: "0.1.0" do
  set :profile, :no_std_core
  set :rust, :none

  enum :State, variants: [:idle, :run, :halt]

  state :Counter do
    field :value, :u64, default: 0, min: 0, max: 1000
    invariant :bounded do |c|
      c.value <= 1000
    end
  end

  step :bump, state: :Counter, returns: :u64 do
    param :n, :u64, min: 0, max: 10
    body do |state, n|
      case n
      when 0
        state.value = state.value.saturating_add(1)
      when 1, 2
        state.value = state.value.saturating_add(10)
      else
        state.value = state.value.saturating_add(100)
      end
      state.value
    end
  end

  fn :classify, returns: :u64 do
    param :n, :u64
    body do |n|
      case n
      when 0
        100
      when 1, 2
        200
      else
        300
      end
    end
  end

  fn :state_score, returns: :u64 do
    param :s, :State
    body do |s|
      case s
      when State::Idle then 10
      when State::Run then 20
      when State::Halt then 30
      end
    end
  end

  fn :flag_score, returns: :u64 do
    param :b, :bool
    body do |b|
      case b
      when true then 1
      when false then 0
      end
    end
  end

  fn :mixed_ops, returns: :u64 do
    param :n, :u64
    body do |n|
      case n % 3
      when 0 then 0
      when 1 then 7
      else 13
      end
    end
  end

  law :classify_total, cases: 24 do
    forall :n, :u64, min: 0, max: 9
    body do |n|
      case n
      when 0
        classify(n) == 100
      when 1, 2
        classify(n) == 200
      else
        classify(n) == 300
      end
    end
  end
end
"#;

const MISSING_ELSE_SPEC: &str = r#"
core "missing_else", version: "0.1.0" do
  set :profile, :no_std_core
  set :rust, :none

  fn :pick, returns: :u64 do
    param :n, :u64
    body do |n|
      case n
      when 0
        1
      when 1, 2
        2
      end
    end
  end
end
"#;

const UNREACHABLE_ELSE_SPEC: &str = r#"
core "unreachable_else", version: "0.1.0" do
  set :profile, :no_std_core
  set :rust, :none

  fn :pick, returns: :u64 do
    param :b, :bool
    body do |b|
      case b
      when true then 1
      when false then 2
      else 3
      end
    end
  end
end
"#;

const MIXED_BRANCH_SPEC: &str = r#"
core "mixed_branch", version: "0.1.0" do
  set :profile, :no_std_core
  set :rust, :none

  fn :pick, returns: :u64 do
    param :n, :u64
    body do |n|
      case n
      when 0 then true
      when 1 then false
      else 3
      end
    end
  end
end
"#;

const PROBE: &str = r#"
fn main() {
    assert_eq!(case_when::classify(0), 100);
    assert_eq!(case_when::classify(1), 200);
    assert_eq!(case_when::classify(2), 200);
    assert_eq!(case_when::classify(3), 300);
    assert_eq!(case_when::classify(9), 300);

    assert_eq!(case_when::state_score(case_when::State::Idle), 10);
    assert_eq!(case_when::state_score(case_when::State::Run), 20);
    assert_eq!(case_when::state_score(case_when::State::Halt), 30);

    assert_eq!(case_when::flag_score(true), 1);
    assert_eq!(case_when::flag_score(false), 0);

    assert_eq!(case_when::mixed_ops(0), 0);
    assert_eq!(case_when::mixed_ops(1), 7);
    assert_eq!(case_when::mixed_ops(5), 13);

    let mut counter = case_when::Counter::new();
    assert!(counter.check_invariants());
    assert_eq!(counter.bump(0), 1);
    assert_eq!(counter.bump(2), 11);
    assert_eq!(counter.bump(5), 111);
    assert!(counter.check_invariants());
}
"#;

static SEQ: AtomicU64 = AtomicU64::new(0);

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(prefix: &str) -> Self {
        let n = SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("{prefix}_{}_{n}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp dir");
        Self(dir)
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn assert_crate_green(files: &BTreeMap<String, String>, crate_name: &str) {
    let lib_rs = files.get("src/lib.rs").expect("src/lib.rs emitted");
    let tmp = TempDirGuard::new(crate_name);
    let lib_path = tmp.0.join("lib.rs");
    let rlib_path = tmp.0.join(format!("lib{crate_name}.rlib"));
    let probe_path = tmp.0.join("probe.rs");
    let probe_bin = tmp.0.join("probe");

    fs::write(&lib_path, lib_rs).expect("write lib.rs");
    let compile_lib = Command::new("rustc")
        .args([
            "--edition",
            "2021",
            "--crate-type",
            "lib",
            "--crate-name",
            crate_name,
            "-D",
            "warnings",
        ])
        .arg(&lib_path)
        .arg("-o")
        .arg(&rlib_path)
        .output()
        .expect("spawn rustc lib");
    assert!(
        compile_lib.status.success(),
        "rustc -D warnings failed on {crate_name}:\n{}\n--- lib.rs ---\n{lib_rs}",
        String::from_utf8_lossy(&compile_lib.stderr)
    );

    let extern_flag = format!("{crate_name}={}", rlib_path.display());
    fs::write(&probe_path, PROBE).expect("write probe.rs");
    let compile_probe = Command::new("rustc")
        .args(["--edition", "2021", "--extern"])
        .arg(&extern_flag)
        .arg(&probe_path)
        .arg("-o")
        .arg(&probe_bin)
        .output()
        .expect("spawn rustc probe");
    assert!(
        compile_probe.status.success(),
        "rustc probe failed:\n{}",
        String::from_utf8_lossy(&compile_probe.stderr)
    );
    let run = Command::new(&probe_bin).output().expect("run probe");
    assert!(run.status.success(), "probe failed: {}", String::from_utf8_lossy(&run.stderr));

    let laws_rs = files.get("tests/laws.rs").expect("tests/laws.rs emitted");
    let laws_path = tmp.0.join("laws.rs");
    let laws_bin = tmp.0.join("laws");
    fs::write(&laws_path, laws_rs).expect("write laws.rs");
    let compile_laws = Command::new("rustc")
        .args(["--edition", "2021", "--test", "--extern"])
        .arg(&extern_flag)
        .arg(&laws_path)
        .arg("-o")
        .arg(&laws_bin)
        .output()
        .expect("spawn rustc laws");
    assert!(
        compile_laws.status.success(),
        "rustc --test laws failed:\n{}",
        String::from_utf8_lossy(&compile_laws.stderr)
    );
    let run_laws = Command::new(&laws_bin).output().expect("run laws");
    assert!(
        run_laws.status.success(),
        "emitted law tests failed: {}\n{}",
        String::from_utf8_lossy(&run_laws.stdout),
        String::from_utf8_lossy(&run_laws.stderr)
    );
}

fn assert_error_code(src: &str, expected_code: &str) {
    let err = compile("case_when.rbst", src).expect_err("expected compile failure");
    let codes: Vec<Option<&str>> = err.diagnostics.iter().map(|d| d.code.as_deref()).collect();
    assert!(
        codes.iter().any(|c| *c == Some(expected_code)),
        "expected diagnostic code {expected_code}, got {codes:?} (messages: {:?})",
        err.diagnostics.iter().map(|d| &d.message).collect::<Vec<_>>()
    );
}

#[test]
fn case_when_specialized_emitter_matches_values_and_laws() {
    let files = ZeroCoreDomain
        .emit("case_when.rbst", CASE_SPEC)
        .expect("specialized emit succeeds");
    let lib_rs = files.get("src/lib.rs").expect("src/lib.rs emitted");
    assert!(lib_rs.contains("match n"), "expected integer case to lower to match:\n{lib_rs}");
    assert!(lib_rs.contains("1 | 2 =>"), "expected multi-pattern arm:\n{lib_rs}");
    assert!(lib_rs.contains("_ =>"), "expected else wildcard arm:\n{lib_rs}");
    assert!(lib_rs.contains("State::Idle =>"), "expected enum variant arm:\n{lib_rs}");
    assert!(lib_rs.contains("State::Halt => { 30 }"), "expected exhaustive enum tail:\n{lib_rs}");
    assert!(lib_rs.contains("true =>"), "expected bool arm:\n{lib_rs}");
    assert_crate_green(&files, "case_when");
}

#[test]
fn case_when_ir_lowering_matches_tier0_and_compiles_warning_free() {
    let (files, digest, _notices) = emit_via_ir("case_when.rbst", CASE_SPEC).expect("IR emit succeeds");
    assert_eq!(digest.sha256.len(), 64);
    let ir_mod = lower_to_ir("case_when.rbst", CASE_SPEC).expect("Tier-0 lowering succeeds");

    let cfg = EvalConfig::default();
    let expected = [(0u64, 100u64), (1, 200), (2, 200), (3, 300), (9, 300)];
    for (n, want) in expected {
        let got = eval_fn(&ir_mod, "classify", vec![IrValue::U64(n)], &cfg).expect("eval classify");
        assert_eq!(got, IrValue::U64(want), "Tier-0 classify({n})");
    }
    let enum_idle = eval_fn(
        &ir_mod,
        "state_score",
        vec![IrValue::Enum {
            enum_name: "State".to_string(),
            variant: "Idle".to_string(),
            fields: Vec::new(),
        }],
        &cfg,
    )
    .expect("eval state_score");
    assert_eq!(enum_idle, IrValue::U64(10));

    assert_crate_green(&files, "case_when");
}

#[test]
fn integer_case_without_else_fails_closed() {
    assert_error_code(MISSING_ELSE_SPEC, "E-ZERO-CASE");
}

#[test]
fn redundant_else_on_exhaustive_case_fails_closed() {
    assert_error_code(UNREACHABLE_ELSE_SPEC, "E-ZERO-CASE");
}

#[test]
fn mixed_branch_result_types_fail_closed() {
    assert_error_code(MIXED_BRANCH_SPEC, "E-ZERO-CASE");
}
