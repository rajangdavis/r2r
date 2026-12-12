use r2r_core::anneal_emit::{
    audit_receipt_v3_for_profile, preflight_bundle, skip_live_anneal_requested,
    verify_bundle_with_cargo_anneal, AnnealProfile, AnnealRunStatus,
};
use r2r_core::laws_domain::{
    compile, emit_laws_anneal_bundle, has_v1_lean_roots, has_v2_memory_constructs,
    v1_root_name, v2_root_name, AnnealEligibility, LawsDomain,
};
use r2r_core::{Domain, Profiler};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

static TEMP_SEQ: AtomicU64 = AtomicU64::new(1);

struct TempDirGuard(PathBuf);
impl Drop for TempDirGuard {
    fn drop(&mut self) { let _ = fs::remove_dir_all(&self.0); }
}

fn temp_dir(label: &str) -> TempDirGuard {
    let id = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("r2r_laws_domain_{label}_{}_{id}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp dir");
    TempDirGuard(dir)
}

fn rustc_compile(dir: &Path, crate_name: &str, crate_type: &str, src: &str) -> PathBuf {
    let lib = dir.join("lib.rs");
    fs::write(&lib, src).expect("write lib.rs");
    let out = Command::new("rustc")
        .args(["--edition", "2021", "--crate-type", crate_type, "--crate-name", crate_name, "-D", "warnings", "--out-dir"])
        .arg(dir).arg(&lib).output().expect("rustc available");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "rustc ({crate_type}) failed:\n{stderr}\n--- SOURCE ---\n{src}");
    assert!(stderr.trim().is_empty(), "rustc ({crate_type}) emitted warnings:\n{stderr}");
    let ext = match crate_type {
        "lib" | "rlib" => "rlib",
        "cdylib" => if cfg!(target_os = "macos") { "dylib" } else if cfg!(windows) { "dll" } else { "so" },
        other => other,
    };
    let artifact = dir.join(format!("lib{crate_name}.{ext}"));
    assert!(artifact.exists(), "missing artifact {}", artifact.display());
    artifact
}

fn run_driver(dir: &Path, crate_name: &str, rlib: &Path, driver_src: &str) -> String {
    let driver_path = dir.join("driver.rs");
    let exe = dir.join("driver");
    fs::write(&driver_path, driver_src).expect("write driver");
    let build = Command::new("rustc")
        .args(["--edition", "2021", "-D", "warnings", "-L"]).arg(dir)
        .arg("--extern").arg(format!("{crate_name}={}", rlib.display()))
        .arg("-o").arg(&exe).arg(&driver_path).output().expect("rustc driver");
    assert!(build.status.success(), "driver build failed:\n{}", String::from_utf8_lossy(&build.stderr));
    let run = Command::new(&exe).output().expect("run driver");
    assert!(run.status.success(), "driver failed:\n{}", String::from_utf8_lossy(&run.stderr));
    String::from_utf8_lossy(&run.stdout).to_string()
}

const FULL_IDIOMS_SPEC: &str = r#"
laws "ledger_math" do
  set :version, "0.2.0"
  set :rust, :none

  struct :Point do
    field :x, :i64
    field :y, :i64
  end

  enum :Decision do
    variant :Allow
    variant :Limit, :i64
    variant :Deny, reason: :string
  end

  newtype :Port, :i64, min: 1, max: 65535

  # Clamp an integer into [lo, hi] using pure comparisons.
  # : (i64, i64, i64) -> i64
  def clamp_i64(x, lo, hi)
    if x < lo
      lo
    elsif x > hi
      hi
    else
      x
    end
  end

  sig { params(a: Integer, b: Integer).returns(Integer) }
  def safe_sum(a, b)
    a + b
  end

  # : (i32, bool) -> bool
  def allow_code?(code, active)
    unless active
      return false
    end
    code >= 0
  end

  # : (f64, f64) -> f64
  def blend_half(a, b)
    (a + b) * 0.5
  end

  # : (Decision) -> i64
  def decision_score(d)
    case d
    in Decision::Allow
      100
    in Decision::Limit(n)
      clamp_i64(n, 0, 100)
    in Decision::Deny(reason: _)
      0
    end
  end

  # : (Array[Integer]) -> Array[Integer]
  def positive_doubled(xs)
    xs.select { |n| n > 0 }.map { |n| clamp_i64(n, 0, 50) }
  end

  # : (String) -> String
  def normalize_tag(s)
    s.strip.downcase
  end

  # : (Point) -> bool
  def in_quadrant_one?(p)
    p.x >= 0 && p.y >= 0
  end

  law :clamp_within_bounds, forall: { x: :i64, lo: { type: :i64, min: -100, max: 0 }, hi: { type: :i64, min: 0, max: 100 } }, cases: 128 do |x, lo, hi|
    v = clamp_i64(x, lo, hi)
    v >= lo && v <= hi
  end

  law :safe_sum_commutative, forall: { a: { type: :i64, min: -1000, max: 1000 }, b: { type: :i64, min: -1000, max: 1000 } }, cases: 64 do |a, b|
    safe_sum(a, b) == safe_sum(b, a)
  end

  law :point_quadrant_consistent, forall: :Point, cases: 32 do |pt|
    in_quadrant_one?(pt) == (pt.x >= 0 && pt.y >= 0)
  end

  law :smoke_examples do
    clamp_i64(42, 0, 10) == 10 && normalize_tag("  Hi ") == "hi"
  end
end
"#;

#[test]
fn full_body_compiler_and_rustc_lib_cdylib_oracle() {
    let domain = LawsDomain;
    assert_eq!(domain.root_keyword(), "laws");
    assert_eq!(domain.domain(), "laws");
    assert_eq!(domain.name(), "r2r-laws");
    let mut prof = Profiler::new("ledger_math.rbst", FULL_IDIOMS_SPEC.len());
    let (refl, files) = domain.compile_emit("ledger_math.rbst", FULL_IDIOMS_SPEC, &mut prof).expect("compile_emit ok");
    assert_eq!(refl.domain, "laws");
    assert_eq!(refl.root_keyword, "laws");
    assert_eq!(refl.unit_name, "ledger_math");
    assert_eq!(refl.version, "0.2.0");
    assert!(refl.pure_dsl);
    assert_eq!(refl.rust_items_count, 0);
    assert_eq!(refl.types.len(), 3);
    assert_eq!(refl.entrypoints.len(), 8);
    assert_eq!(refl.laws.len(), 4);
    assert!(!refl.schema_fp.is_empty());

    let cargo = files.get("Cargo.toml").expect("Cargo.toml");
    assert!(cargo.contains("crate-type = [\"rlib\", \"cdylib\"]"));
    assert!(cargo.contains("proptest = \"1\""));
    let kani = files.get("kani_proofs.rs").expect("kani_proofs.rs");
    assert!(kani.contains("#[kani::proof]"));
    assert!(kani.contains("verify_law_clamp_within_bounds"));

    let lib_rs = files.get("src/lib.rs").expect("src/lib.rs");
    assert!(lib_rs.contains("#[forbid(unsafe_code)]\npub mod unit"));
    assert!(!lib_rs.contains("unsafe {"));
    assert!(lib_rs.contains("pub extern \"C\" fn ledger_math_clamp_i64"));
    assert!(lib_rs.contains("pub extern \"C\" fn ledger_math_allow_code_q"));
    assert!(lib_rs.contains("pub extern \"C\" fn ledger_math_blend_half"));
    assert!(!lib_rs.contains("pub extern \"C\" fn ledger_math_safe_sum"));
    assert!(!lib_rs.contains("pub extern \"C\" fn ledger_math_normalize_tag"));

    let dir = temp_dir("full_oracle");
    let rlib = rustc_compile(&dir.0, "ledger_math", "lib", lib_rs);
    let _cdylib = rustc_compile(&dir.0, "ledger_math", "cdylib", lib_rs);

    let driver = r#"
fn main() {
    assert_eq!(ledger_math::clamp_i64(42, 0, 10), 10);
    assert_eq!(ledger_math::safe_sum(19, 23).unwrap(), 42);
    assert!(ledger_math::allow_code_q(7, true));
    assert!(!ledger_math::allow_code_q(7, false));
    assert_eq!(ledger_math::decision_score(&ledger_math::Decision::Limit(250)), 100);
    assert_eq!(ledger_math::positive_doubled(&[-5, 3, 99]), vec![3, 50]);
    assert_eq!(ledger_math::normalize_tag("  R2R  "), "r2r");
    assert!(ledger_math::in_quadrant_one_q(&ledger_math::Point { x: 1, y: 2 }));
    assert!(ledger_math::Port::new(8080).is_ok());
    assert!(ledger_math::Port::new(0).is_err());
    println!("OK");
}
"#;
    assert_eq!(run_driver(&dir.0, "ledger_math", &rlib, driver).trim(), "OK");
}

#[test]
fn ruby_fiddle_wrapper_syntax_and_live_cdylib_execution() {
    let files = LawsDomain.emit("ledger_math.rbst", FULL_IDIOMS_SPEC).expect("emit ok");
    let lib_rs = files.get("src/lib.rs").expect("lib.rs");
    let rb = files.get("ledger_math.rb").expect("ledger_math.rb");
    assert!(rb.contains("require \"fiddle\""));
    assert!(rb.contains("module LedgerMath"));
    assert!(rb.contains("def self.clamp_i64(x, lo, hi)"));
    assert!(rb.contains("def self.allow_code?(code, active)"));
    assert!(rb.contains("def self.blend_half(a, b)"));
    assert!(rb.contains("not bridged over scalar Fiddle"));

    let dir = temp_dir("fiddle_oracle");
    let cdylib = rustc_compile(&dir.0, "ledger_math", "cdylib", lib_rs);
    let rb_path = dir.0.join("ledger_math.rb");
    fs::write(&rb_path, rb).expect("write rb");

    let ruby_ok = Command::new("ruby").arg("--version").output().map(|o| o.status.success()).unwrap_or(false);
    assert!(ruby_ok, "ruby must be installed in raj-dev to execute Fiddle wrapper oracle");

    let syntax = Command::new("ruby").args(["-c"]).arg(&rb_path).output().expect("ruby -c");
    assert!(syntax.status.success(), "ruby -c failed: {}", String::from_utf8_lossy(&syntax.stderr));

    // 1. Always verify real dynamic cdylib C-ABI exports and runtime return values via dynamic linking.
    let c_driver = dir.0.join("c_abi_driver.rs");
    let c_exe = dir.0.join("c_abi_driver");
    fs::write(&c_driver, r#"
extern "C" {
    fn ledger_math_clamp_i64(x: i64, lo: i64, hi: i64) -> i64;
    fn ledger_math_allow_code_q(code: i32, active: bool) -> bool;
    fn ledger_math_blend_half(a: f64, b: f64) -> f64;
}
fn main() {
    unsafe {
        assert_eq!(ledger_math_clamp_i64(50, 0, 10), 10);
        assert_eq!(ledger_math_clamp_i64(-5, 0, 10), 0);
        assert!(ledger_math_allow_code_q(1, true));
        assert!(!ledger_math_allow_code_q(1, false));
        assert!((ledger_math_blend_half(2.0, 6.0) - 4.0).abs() < 1e-9);
    }
    println!("C_ABI_OK");
}
"#).expect("write c_abi_driver");
    let rpath = format!("-Wl,-rpath,{}", dir.0.display());
    let link = Command::new("rustc")
        .args(["--edition", "2021", "-D", "warnings", "-L"]).arg(&dir.0)
        .args(["-l", "dylib=ledger_math", "-C"]).arg(format!("link-arg={rpath}"))
        .arg("-o").arg(&c_exe).arg(&c_driver).output().expect("rustc c_abi_driver");
    assert!(link.status.success(), "cdylib link failed:\n{}", String::from_utf8_lossy(&link.stderr));
    let c_run = Command::new(&c_exe).output().expect("run c_abi_driver");
    assert!(c_run.status.success(), "cdylib runtime failed:\n{}", String::from_utf8_lossy(&c_run.stderr));
    assert_eq!(String::from_utf8_lossy(&c_run.stdout).trim(), "C_ABI_OK");

    // 2. When the Ruby runtime includes the fiddle gem (Ruby <=3.4 or bundled fiddle on Ruby 4.0+),
    //    also execute the emitted Fiddle wrapper live against the compiled cdylib.
    let has_fiddle = Command::new("ruby").args(["-rfiddle", "-e", "exit 0"]).output().map(|o| o.status.success()).unwrap_or(false);
    if has_fiddle {
        let script = format!(
            "require {:?}; LedgerMath.load({:?}); raise 'clamp' unless LedgerMath.clamp_i64(50, 0, 10) == 10; raise 'clamp_lo' unless LedgerMath.clamp_i64(-5, 0, 10) == 0; raise 'bool_t' unless LedgerMath.allow_code?(1, true) == true; raise 'bool_f' unless LedgerMath.allow_code?(1, false) == false; raise 'f64' unless (LedgerMath.blend_half(2.0, 6.0) - 4.0).abs < 1e-9; puts 'FIDDLE_OK'",
            rb_path.to_string_lossy(),
            cdylib.to_string_lossy()
        );
        let run = Command::new("ruby").args(["-e", &script]).output().expect("run ruby fiddle");
        assert!(run.status.success(), "ruby Fiddle call failed:\n{}", String::from_utf8_lossy(&run.stderr));
        assert_eq!(String::from_utf8_lossy(&run.stdout).trim(), "FIDDLE_OK");
    }
}

#[test]
fn rejects_classes_modules_metaprogramming_and_untyped_defs() {
    let bad_cases = [
        ("top_class", "class Foo; end"),
        ("nested_class", "laws \"bad\" do\n  class Inner; end\nend"),
        ("nested_module", "laws \"bad\" do\n  module Helper; end\nend"),
        ("eval_call", "laws \"bad\" do\n  # : (i64) -> i64\n  def f(x)\n    eval(\"1\")\n    x\n  end\nend"),
        ("define_method", "laws \"bad\" do\n  define_method(:x) { 1 }\nend"),
        ("send_call", "laws \"bad\" do\n  # : (i64) -> i64\n  def f(x)\n    x.send(:to_s)\n    x\n  end\nend"),
        ("public_send", "laws \"bad\" do\n  # : (i64) -> i64\n  def f(x)\n    x.public_send(:abs)\n  end\nend"),
        ("method_missing_def", "laws \"bad\" do\n  # : (i64) -> i64\n  def method_missing(x)\n    x\n  end\nend"),
        ("const_set", "laws \"bad\" do\n  const_set(:X, 1)\nend"),
        ("instance_eval", "laws \"bad\" do\n  # : (i64) -> i64\n  def f(x)\n    x.instance_eval { 1 }\n  end\nend"),
        ("rust_escape", "laws \"bad\" do\n  set :rust, :allow\nend"),
    ];
    for (label, src) in bad_cases {
        let err = compile(&format!("{label}.rbst"), src).expect_err(&format!("{label} must be rejected"));
        let msg = err.to_string();
        assert!(!msg.is_empty(), "{label}: empty diagnostic");
    }

    let untyped = "laws \"bad\" do\n  def nope(a, b)\n    a\n  end\nend";
    let err = compile("untyped.rbst", untyped).expect_err("untyped def must fail");
    let msg = err.to_string();
    assert!(msg.contains("# :") && msg.contains("sig"), "expected RBS/sig hint, got: {msg}");
}

#[test]
fn honest_lean_classification_and_fail_closed_heap_only_unit() {
    let ir = compile("ledger_math.rbst", FULL_IDIOMS_SPEC).expect("compile ok");
    let by_name = |n: &str| ir.fns.iter().find(|f| f.name == n).expect(n).eligibility.clone();
    assert_eq!(by_name("clamp_i64"), AnnealEligibility::V1Scalar);
    assert_eq!(by_name("allow_code?"), AnnealEligibility::V1Scalar);
    assert_eq!(by_name("in_quadrant_one?"), AnnealEligibility::V2Memory);
    assert!(matches!(by_name("safe_sum"), AnnealEligibility::ProptestKaniOnly(r) if r.contains("Proptest + Kani only")));
    assert!(matches!(by_name("blend_half"), AnnealEligibility::ProptestKaniOnly(r) if r.contains("f64")));
    assert!(matches!(by_name("normalize_tag"), AnnealEligibility::ProptestKaniOnly(r) if r.contains("String")));
    assert!(matches!(by_name("positive_doubled"), AnnealEligibility::ProptestKaniOnly(r) if r.contains("Vec")));
    assert!(matches!(by_name("decision_score"), AnnealEligibility::ProptestKaniOnly(r) if r.contains("Decision")));
    assert!(has_v1_lean_roots(&ir));
    assert!(has_v2_memory_constructs(&ir));

    let heap_only = r#"
laws "heap_only" do
  # : (String) -> String
  def shout(s)
    s.upcase
  end
  # : (f64, f64) -> f64
  def avg(a, b)
    (a + b) * 0.5
  end
  law :shout_non_empty, forall: { s: :string }, cases: 16 do |s|
    shout(s).length == s.length
  end
end
"#;
    let heap_ir = compile("heap_only.rbst", heap_only).expect("heap unit compiles");
    assert!(!has_v1_lean_roots(&heap_ir));
    assert!(!has_v2_memory_constructs(&heap_ir));
    let err_v1 = emit_laws_anneal_bundle(&heap_ir, AnnealProfile::V1Scalar).expect_err("must fail closed for v1");
    assert!(err_v1.contains("Proptest + Kani only"), "unexpected v1 err: {err_v1}");
    let err_v2 = emit_laws_anneal_bundle(&heap_ir, AnnealProfile::V2Memory).expect_err("must fail closed for v2");
    assert!(err_v2.contains("Proptest + Kani only"), "unexpected v2 err: {err_v2}");
}

const V1_PURE_SPEC: &str = r#"
laws "scalar_guard" do
  newtype :Limit, :i64, min: 1, max: 1000

  # : (i64, i64, i64) -> i64
  def clamp_bound(x, lo, hi)
    if x < lo
      lo
    elsif x > hi
      hi
    else
      x
    end
  end

  law :bound_order, forall: { x: { type: :i64, min: -500, max: 500 } }, cases: 64 do |x|
    v = clamp_bound(x, 0, 100)
    v >= 0 && v <= 100
  end
end
"#;

const V2_STRUCT_SPEC: &str = r#"
laws "packet_guard" do
  struct :Header do
    field :version, :i32
    field :length, :i64
    field :ok, :bool
  end

  # : (Header) -> bool
  def valid_header?(h)
    h.ok && h.version >= 1 && h.length >= 0
  end

  law :header_law, forall: :Header, cases: 32 do |h|
    valid_header?(h) == (h.ok && h.version >= 1 && h.length >= 0)
  end
end
"#;

#[test]
fn anneal_v1_preflight_rustc_and_live_positive_plus_mutant_kill() {
    let ir = compile("scalar_guard.rbst", V1_PURE_SPEC).expect("v1 compiles");
    assert!(has_v1_lean_roots(&ir));
    let bundle = emit_laws_anneal_bundle(&ir, AnnealProfile::V1Scalar).expect("v1 bundle");
    assert_eq!(bundle.roots, vec![v1_root_name("scalar_guard")]);
    preflight_bundle(&bundle).expect("v1 preflight ok");

    let dir = temp_dir("anneal_v1");
    let rlib = rustc_compile(&dir.0, &bundle.crate_name, "lib", &bundle.rust_source);
    let driver = format!("fn main() {{ println!(\"{{}}\", {}::{}()); }}\n", bundle.crate_name, v1_root_name("scalar_guard"));
    assert_eq!(run_driver(&dir.0, &bundle.crate_name, &rlib, &driver).trim(), "1");

    // Real Ruby V1 mutant: break clamp_bound upper clamp (`elsif x > hi` returns `x` instead of `hi`).
    let mutated_ruby = V1_PURE_SPEC.replacen("elsif x > hi\n      hi", "elsif x > hi\n      x", 1);
    assert_ne!(mutated_ruby, V1_PURE_SPEC, "v1 Ruby mutation must take effect");
    let mut_ir = compile("scalar_guard_mut.rbst", &mutated_ruby).expect("mutated v1 Ruby compiles");
    let mutant = emit_laws_anneal_bundle(&mut_ir, AnnealProfile::V1Scalar).expect("mutated v1 bundle");
    preflight_bundle(&mutant).expect("mutated v1 bundle passes preflight");
    let mut_dir = temp_dir("anneal_v1_mut_exec");
    let mut_rlib = rustc_compile(&mut_dir.0, &mutant.crate_name, "lib", &mutant.rust_source);
    assert_eq!(run_driver(&mut_dir.0, &mutant.crate_name, &mut_rlib, &driver).trim(), "0", "real Ruby V1 mutant must return 0");

    if skip_live_anneal_requested() {
        return;
    }
    let v1_dir = temp_dir("live_v1");
    let live = verify_bundle_with_cargo_anneal(&bundle, &v1_dir.0);
    assert_eq!(live.status, AnnealRunStatus::Verified, "live v1 failed: {}", live.detail);
    let audit = live.audit.expect("v1 receipt audit");
    assert!(audit.valid && audit.untainted, "v1 audit failed: {:?}", audit.errors);

    let v1_mut_dir = temp_dir("live_v1_mut");
    let killed = verify_bundle_with_cargo_anneal(&mutant, &v1_mut_dir.0);
    assert_eq!(killed.status, AnnealRunStatus::Failed, "real Ruby v1 mutant must be killed: {}", killed.detail);
}

#[test]
fn anneal_v2_preflight_rustc_and_live_positive_plus_mutant_kill() {
    let ir = compile("packet_guard.rbst", V2_STRUCT_SPEC).expect("v2 compiles");
    assert!(has_v2_memory_constructs(&ir));
    let bundle = emit_laws_anneal_bundle(&ir, AnnealProfile::V2Memory).expect("v2 bundle");
    assert_eq!(bundle.roots, vec![v2_root_name("packet_guard")]);
    preflight_bundle(&bundle).expect("v2 preflight ok");

    let dir = temp_dir("anneal_v2");
    let rlib = rustc_compile(&dir.0, &bundle.crate_name, "lib", &bundle.rust_source);
    let driver = format!("fn main() {{ println!(\"{{}}\", {}::{}(&[1u8, 2, 3])); }}\n", bundle.crate_name, v2_root_name("packet_guard"));
    assert_eq!(run_driver(&dir.0, &bundle.crate_name, &rlib, &driver).trim(), "1");

    // Real Ruby V2 mutant: break valid_header? (`h.version >= 1` -> `h.version >= 2`) while header_law expects `>= 1`.
    let mutated_ruby = V2_STRUCT_SPEC.replacen("h.ok && h.version >= 1", "h.ok && h.version >= 2", 1);
    assert_ne!(mutated_ruby, V2_STRUCT_SPEC, "v2 Ruby mutation must take effect");
    let mut_ir = compile("packet_guard_mut.rbst", &mutated_ruby).expect("mutated v2 Ruby compiles");
    let mutant = emit_laws_anneal_bundle(&mut_ir, AnnealProfile::V2Memory).expect("mutated v2 bundle");
    preflight_bundle(&mutant).expect("mutated v2 bundle passes preflight");
    let mut_dir = temp_dir("anneal_v2_mut_exec");
    let mut_rlib = rustc_compile(&mut_dir.0, &mutant.crate_name, "lib", &mutant.rust_source);
    assert_eq!(run_driver(&mut_dir.0, &mutant.crate_name, &mut_rlib, &driver).trim(), "0", "real Ruby V2 mutant must return 0");

    if skip_live_anneal_requested() {
        return;
    }
    let v2_dir = temp_dir("live_v2");
    let live = verify_bundle_with_cargo_anneal(&bundle, &v2_dir.0);
    assert_eq!(live.status, AnnealRunStatus::Verified, "live v2 failed: {}", live.detail);
    let receipt = live.receipt.expect("v2 receipt");
    let receipt_json = serde_json::to_string(&receipt).expect("serialize receipt");
    let audit = audit_receipt_v3_for_profile(&receipt_json, AnnealProfile::V2Memory);
    assert!(audit.valid && audit.untainted, "v2 audit failed: {:?}", audit.errors);
    assert!(receipt.assumptions.iter().any(|a| a.to_ascii_lowercase().contains("profile v2")), "missing profile v2 assumption");

    let v2_mut_dir = temp_dir("live_v2_mut");
    let killed = verify_bundle_with_cargo_anneal(&mutant, &v2_mut_dir.0);
    assert_eq!(killed.status, AnnealRunStatus::Failed, "real Ruby v2 mutant must be killed: {}", killed.detail);
}

#[test]
fn transitive_helper_eligibility_recursion_and_nested_v1_inlining() {
    let transitive_spec = r#"
laws "transitive_guard" do
  # : (i64) -> i64
  def heap_leaf(x)
    s = x.to_s
    s.length
  end

  # : (i64) -> i64
  def mid_fn(x)
    heap_leaf(x)
  end

  # : (i64) -> i64
  def top_fn(x)
    mid_fn(x)
  end

  # : (i64) -> i64
  def rec_fn(x)
    if x <= 0
      0
    else
      rec_fn(x)
    end
  end
end
"#;
    let ir = compile("transitive_guard.rbst", transitive_spec).expect("transitive spec compiles");
    assert!(!has_v1_lean_roots(&ir), "transitive heap callers & recursive fns must not claim V1 Lean");
    assert!(!has_v2_memory_constructs(&ir));
    for name in ["heap_leaf", "mid_fn", "top_fn", "rec_fn"] {
        let f = ir.fns.iter().find(|f| f.name == name).expect(name);
        assert!(
            matches!(f.eligibility, AnnealEligibility::ProptestKaniOnly(_)),
            "{name} must be ProptestKaniOnly, got {:?}",
            f.eligibility
        );
    }
    assert!(emit_laws_anneal_bundle(&ir, AnnealProfile::V1Scalar).is_err());

    let nested_v1 = r#"
laws "nested_guard" do
  # : (i64, i64) -> i64
  def min_two(a, b)
    if a < b
      return a
    end
    b
  end

  # : (i64, i64, i64) -> i64
  def min_three(a, b, c)
    min_two(min_two(a, b), c)
  end

  law :min_three_le_all, forall: { a: { type: :i64, min: -10, max: 10 }, b: { type: :i64, min: -10, max: 10 }, c: { type: :i64, min: -10, max: 10 } }, cases: 32 do |a, b, c|
    m = min_three(a, b, c)
    m <= a && m <= b && m <= c
  end
end
"#;
    let nir = compile("nested_guard.rbst", nested_v1).expect("nested v1 compiles");
    let bundle = emit_laws_anneal_bundle(&nir, AnnealProfile::V1Scalar).expect("nested v1 bundle");
    let dir = temp_dir("nested_v1_pos");
    let rlib = rustc_compile(&dir.0, &bundle.crate_name, "lib", &bundle.rust_source);
    let drv = format!("fn main() {{ println!(\"{{}}\", {}::{}()); }}\n", bundle.crate_name, v1_root_name("nested_guard"));
    assert_eq!(run_driver(&dir.0, &bundle.crate_name, &rlib, &drv).trim(), "1");

    let mut_src = nested_v1.replacen("if a < b", "if a > b", 1);
    let mir = compile("nested_guard_mut.rbst", &mut_src).expect("nested mutant compiles");
    let mbundle = emit_laws_anneal_bundle(&mir, AnnealProfile::V1Scalar).expect("nested mutant bundle");
    let mdir = temp_dir("nested_v1_mut");
    let mrlib = rustc_compile(&mdir.0, &mbundle.crate_name, "lib", &mbundle.rust_source);
    assert_eq!(run_driver(&mdir.0, &mbundle.crate_name, &mrlib, &drv).trim(), "0");
}
