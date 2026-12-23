use r2r_core::reflect::Effect;
use r2r_core::{Domain, Profiler};
use r2r_zero_dsl::{compile, ZeroCoreDomain};

const LEDGER_CORE_SPEC: &str = r#"
core "ledger_core", version: "0.1.0" do
  set :profile, :no_std_core
  set :rust, :none
  const :MAX_BALANCE, :u64, 1_000_000

  enum :Status, variants: [:idle, :active, :halted]

  state :Account do
    field :balance, :u64, default: 0, min: 0, max: 1_000_000
    field :seq, :u64, default: 0
    field :status, :Status, default: :idle
    field :digest, :bytes32
    field :tag, bytes: 16
    invariant :bounded_balance do |s|
      s.balance <= MAX_BALANCE
    end
  end

  step :credit, state: :Account, returns: :u64 do
    param :amount, :u64, min: 1, max: 100_000
    body do |state, amount|
      next_bal = state.balance.saturating_add(amount)
      state.balance = next_bal
      state.seq = state.seq.saturating_add(1)
      state.status = Status::Active
      state.balance
    end
  end

  fn :clamp_u64, returns: :u64 do
    param :v, :u64
    param :hi, :u64
    body do |v, hi|
      if v > hi
        hi
      else
        v
      end
    end
  end

  law :credit_monotonic, cases: 64 do
    forall :amount, :u64, min: 1, max: 1000
    body do |amount|
      acc = Account.new
      before = acc.balance
      after = acc.credit(amount)
      after >= before
    end
  end
end
"#;

fn assert_error_code(src: &str, expected_code: &str) {
    let err = compile("test.rbst", src).expect_err("expected compile failure");
    let codes: Vec<Option<&str>> = err.diagnostics.iter().map(|d| d.code.as_deref()).collect();
    assert!(
        codes.iter().any(|c| *c == Some(expected_code)),
        "expected diagnostic code `{expected_code}`, got {codes:?} (messages: {:?})",
        err.diagnostics.iter().map(|d| &d.message).collect::<Vec<_>>()
    );
}

#[test]
fn compiles_and_emits_standalone_no_std_zero_dep_crate() {
    let domain = ZeroCoreDomain;
    assert_eq!(domain.root_keyword(), "core");
    assert_eq!(domain.domain(), "core");
    assert_eq!(domain.name(), "r2r-zero-dsl");

    let mut profiler = Profiler::new("ledger.rbst", LEDGER_CORE_SPEC.len());
    let (table, files) = domain
        .compile_emit("ledger.rbst", LEDGER_CORE_SPEC, &mut profiler)
        .expect("ledger_core compiles");

    assert_eq!(table.compiler, "r2r-zero-dsl");
    assert_eq!(table.domain, "core");
    assert_eq!(table.root_keyword, "core");
    assert_eq!(table.unit_name, "ledger_core");
    assert!(table.pure_dsl);
    assert_eq!(table.rust_items_count, 0);
    assert!(table.crates.is_empty());
    assert!(table.externs.is_empty());
    assert!(!table.schema_fp.is_empty());

    assert_eq!(table.entrypoints.len(), 1);
    assert_eq!(table.entrypoints[0].name, "Account::credit");
    assert_eq!(table.entrypoints[0].effects, vec![Effect::Pure]);

    assert_eq!(table.helpers.len(), 1);
    assert_eq!(table.helpers[0].name, "clamp_u64");
    assert_eq!(table.helpers[0].effects, vec![Effect::Pure]);

    assert_eq!(table.laws.len(), 1);
    assert_eq!(table.laws[0].name, "credit_monotonic");
    assert_eq!(table.laws[0].cases, 64);
    assert!(table.laws[0].is_property);
    assert_eq!(table.laws[0].forall.as_deref(), Some("CreditMonotonicForall"));
    assert_eq!(table.laws[0].target_effects, vec![Effect::Pure]);

    let cargo = files.get("Cargo.toml").expect("Cargo.toml emitted");
    assert!(cargo.contains("name = \"ledger_core\""));
    assert!(cargo.contains("edition = \"2021\""));
    assert!(cargo.contains("[dependencies]\n\n[profile.release]"));
    assert!(cargo.contains("overflow-checks = true"));
    assert!(cargo.contains("lto = true"));
    assert!(cargo.contains("panic = \"abort\""));

    let lib = files.get("src/lib.rs").expect("src/lib.rs emitted");
    assert!(lib.contains("#![no_std]"));
    assert!(lib.contains("#![forbid(unsafe_code)]"));
    assert!(lib.contains("pub const MAX_BALANCE: u64 = 1000000u64;"));
    assert!(lib.contains("pub enum Status"));
    assert!(lib.contains("pub struct Account"));
    assert!(lib.contains("pub digest: [u8; 32],"));
    assert!(lib.contains("pub tag: [u8; 16],"));
    assert!(lib.contains("pub const fn new() -> Self"));
    assert!(lib.contains("pub const fn check_invariants(&self) -> bool"));
    assert!(lib.contains("pub fn credit(&mut self, amount: u64) -> u64"));
    assert!(lib.contains("pub fn clamp_u64(v: u64, hi: u64) -> u64"));
    assert!(lib.contains("if v > hi { hi } else { v }"));
    assert!(!lib.contains("self.balance >= 0u64"));
    assert!(lib.contains("#[cfg(kani)]"));
    assert!(lib.contains("mod kani_proofs"));
    assert!(lib.contains("#[kani::proof]"));
    assert!(lib.contains("fn proof_step_account_credit()"));
    assert!(lib.contains("fn proof_law_credit_monotonic()"));

    let laws_rs = files.get("tests/laws.rs").expect("tests/laws.rs emitted");
    assert!(laws_rs.contains("use ledger_core::*;"));
    assert!(laws_rs.contains("struct SplitMix64"));
    assert!(laws_rs.contains("fn state_account_initial_invariants_hold()"));
    assert!(laws_rs.contains("fn law_credit_monotonic()"));
    assert!(laws_rs.contains("for __case in 0..64u32"));
    assert!(laws_rs.contains("let mut acc = Account::new();"));
}

#[test]
fn supports_fips_pqc_flags_and_checked_arithmetic() {
    let src = r#"
core "vault_core", version: "0.2.0" do
  set :profile, :no_std_core
  set :fips, :strict
  set :pqc, :strict

  const :CAP, :u32, 500

  fn :safe_add, returns: :u32 do
    param :a, :u32
    param :b, :u32
    body do |a, b|
      sum = a.checked_add(b).unwrap_or(CAP)
      if sum > CAP
        CAP
      elsif sum == 0
        0
      else
        sum
      end
    end
  end
end
"#;
    let domain = ZeroCoreDomain;
    let mut profiler = Profiler::new("vault.rbst", src.len());
    let table = domain.compile_check("vault.rbst", src, &mut profiler).expect("compiles");
    assert!(table.fips_strict);
    assert!(table.pqc_strict);
    let files = domain.emit("vault.rbst", src).expect("emits");
    let lib = files.get("src/lib.rs").unwrap();
    assert!(lib.contains("let sum = a.checked_add(b).unwrap_or(CAP);"));
    assert!(lib.contains("else if sum == 0"));
}

#[test]
fn refuses_alloc_types_with_e_zero_no_alloc() {
    for bad_ty in [":string", ":vec", ":array", ":list", ":hash", ":map", ":box", "[:u64]"] {
        let src = format!(
            "core \"bad\" do\n  state :S do\n    field :x, {bad_ty}\n  end\nend\n"
        );
        assert_error_code(&src, "E-ZERO-NO-ALLOC");
    }
}

#[test]
fn refuses_float_types_and_literals_with_e_zero_no_float() {
    for bad_ty in [":f32", ":f64", ":float"] {
        let src = format!(
            "core \"bad\" do\n  state :S do\n    field :x, {bad_ty}\n  end\nend\n"
        );
        assert_error_code(&src, "E-ZERO-NO-FLOAT");
    }
    let lit_src = r#"
core "bad" do
  fn :f, returns: :u64 do
    body do
      1.5
    end
  end
end
"#;
    assert_error_code(lit_src, "E-ZERO-NO-FLOAT");
}

#[test]
fn refuses_rust_escapes_with_e_zero_no_rust() {
    let cases = [
        "core \"bad\" do\n  set :rust, :allow\n  const :X, :u64, 1\nend\n",
        "core \"bad\" do\n  rust \"fn raw() {}\"\n  const :X, :u64, 1\nend\n",
        "core \"bad\" do\n  crate :serde, \"1.0\"\n  const :X, :u64, 1\nend\n",
        "core \"bad\" do\n  extern :c_fn\n  const :X, :u64, 1\nend\n",
    ];
    for src in cases {
        assert_error_code(src, "E-ZERO-NO-RUST");
    }
}

#[test]
fn refuses_impure_effects_with_e_zero_no_effect() {
    let cases = [
        "core \"bad\" do\n  effect :io\n  const :X, :u64, 1\nend\n",
        "core \"bad\" do\n  set :effects, [:net]\n  const :X, :u64, 1\nend\n",
        "core \"bad\" do\n  fn :f, returns: :u64, effects: [:db_write] do\n    body do\n      1\n    end\n  end\nend\n",
        "core \"bad\" do\n  fn :f, returns: :u64, effect: :clock do\n    body do\n      1\n    end\n  end\nend\n",
        "core \"bad\" do\n  fn :f, returns: :u64, effects: [:elicit] do\n    body do\n      1\n    end\n  end\nend\n",
    ];
    for src in cases {
        assert_error_code(src, "E-ZERO-NO-EFFECT");
    }
}

#[test]
fn refuses_duplicate_declarations_with_e_zero_dup_decl() {
    let dup_const = r#"
core "bad" do
  const :LIMIT, :u64, 10
  const :LIMIT, :u64, 20
end
"#;
    assert_error_code(dup_const, "E-ZERO-DUP-DECL");

    let dup_field = r#"
core "bad" do
  state :S do
    field :x, :u64
    field :x, :u64
  end
end
"#;
    assert_error_code(dup_field, "E-ZERO-DUP-DECL");

    let dup_fn = r#"
core "bad" do
  fn :f, returns: :u64 do
    body do
      1
    end
  end
  fn :f, returns: :u64 do
    body do
      2
    end
  end
end
"#;
    assert_error_code(dup_fn, "E-ZERO-DUP-DECL");
}

#[test]
fn refuses_unknown_state_with_e_zero_unknown_state() {
    let src = r#"
core "bad" do
  step :tick, state: :Ghost, returns: :u64 do
    body do |s|
      1
    end
  end
end
"#;
    assert_error_code(src, "E-ZERO-UNKNOWN-STATE");
}

#[test]
fn refuses_bad_bounds_with_e_zero_bad_bounds() {
    let min_gt_max = r#"
core "bad" do
  state :S do
    field :x, :u64, default: 5, min: 10, max: 5
  end
end
"#;
    assert_error_code(min_gt_max, "E-ZERO-BAD-BOUNDS");

    let default_outside = r#"
core "bad" do
  state :S do
    field :x, :u64, default: 50, min: 0, max: 10
  end
end
"#;
    assert_error_code(default_outside, "E-ZERO-BAD-BOUNDS");

    let neg_unsigned = r#"
core "bad" do
  state :S do
    field :x, :u64, min: -1, max: 10
  end
end
"#;
    assert_error_code(neg_unsigned, "E-ZERO-BAD-BOUNDS");
}

#[test]
fn refuses_vacuous_laws_with_e_zero_vacuous_law() {
    let zero_cases = r#"
core "bad" do
  const :X, :u64, 1
  law :empty_cases, cases: 0 do
    body do
      true
    end
  end
end
"#;
    assert_error_code(zero_cases, "E-ZERO-VACUOUS-LAW");

    let missing_body = r#"
core "bad" do
  const :X, :u64, 1
  law :no_body, cases: 16 do
    forall :n, :u64, min: 0, max: 10
  end
end
"#;
    assert_error_code(missing_body, "E-ZERO-VACUOUS-LAW");
}

#[test]
fn refuses_empty_core_with_e_zero_empty_core() {
    let src = r#"
core "empty" do
  set :profile, :no_std_core
end
"#;
    assert_error_code(src, "E-ZERO-EMPTY-CORE");
}

#[test]
fn refuses_unsafe_body_constructs_with_e_zero_body() {
    let str_in_body = r#"
core "bad" do
  fn :f, returns: :u64 do
    body do
      "hello"
    end
  end
end
"#;
    assert_error_code(str_in_body, "E-ZERO-BODY");

    let unknown_call = r#"
core "bad" do
  fn :f, returns: :u64 do
    body do
      unknown_helper(1)
    end
  end
end
"#;
    assert_error_code(unknown_call, "E-ZERO-BODY");

    let mutate_in_invariant = r#"
core "bad" do
  state :S do
    field :x, :u64, default: 0
    invariant :bad_inv do |s|
      s.x = 1
      true
    end
  end
end
"#;
    assert_error_code(mutate_in_invariant, "E-ZERO-BODY");

    let loop_in_body = r#"
core "bad" do
  fn :f, returns: :u64 do
    body do
      while true
        1
      end
    end
  end
end
"#;
    assert_error_code(loop_in_body, "E-ZERO-BODY");
}

#[test]
fn review_hardening_refuses_injection_and_keywords_and_preserves_step_invariants_on_early_return() {
    let bad_version = "core \"ok\", version: \"0.1.0\\\"\\n[dependencies]\\nevil = \\\"1\" do\n  const :X, :u64, 1\nend\n";
    assert_error_code(bad_version, "E-SYNTAX");

    let bad_ident = "core \"ok\" do\n  state \"Foo {} fn pwn() {}\" do\n    field :x, :u64\n  end\nend\n";
    assert_error_code(bad_ident, "E-SYNTAX");

    let bad_kw = "core \"ok\" do\n  state :S do\n    field :type, :u64\n  end\nend\n";
    assert_error_code(bad_kw, "E-SYNTAX");

    assert_eq!(r2r_zero_dsl::ir::crate_ident("core"), "zero_core");
    assert_eq!(r2r_zero_dsl::ir::crate_ident("match"), "zero_match");

    let early_ret = r#"
core "safe_ret", version: "0.1.0" do
  state :Boxed do
    field :v, :u64, default: 0, min: 0, max: 100
    invariant :cap do |s|
      s.v <= 100
    end
  end
  step :set_or_bail, state: :Boxed, returns: :u64 do
    param :x, :u64
    body do |state, x|
      if x > 100
        return state.v
      end
      state.v = x
      state.v
    end
  end
  fn :scoped_and_mut, returns: :u64 do
    param :a, :u64
    body do |a|
      a += 1
      a += 2
      if a > 10
        tmp = a.saturating_sub(1)
        tmp
      else
        tmp = a.saturating_add(1)
        tmp
      end
    end
  end
  law :one_sided_and_min, cases: 8 do
    forall :neg, :i64, max: -2_000_000
    forall :extreme, :i64, min: -9_223_372_036_854_775_808, max: -9_223_372_036_854_775_000
    body do |neg, extreme|
      if neg > -2_000_000
        return false
      end
      extreme <= -9_223_372_036_854_775_000
    end
  end
end
"#;
    let files = ZeroCoreDomain.emit("safe_ret.rbst", early_ret).expect("compiles");
    let lib = files.get("src/lib.rs").unwrap();
    let laws = files.get("tests/laws.rs").unwrap();
    assert!(lib.contains("let __result = '__zero_body: {"));
    assert!(lib.contains("break '__zero_body self.v;"));
    assert!(lib.contains("let mut a = (a + 1);"));
    assert!(lib.contains("let tmp = a.saturating_sub(1);"));
    assert!(lib.contains("let tmp = a.saturating_add(1);"));
    assert!(laws.contains("let __holds: bool = '__zero_body: {"));
    assert!(laws.contains("break '__zero_body false;"));
    assert!(laws.contains("rng.gen_i64_range(-3000000i64, -2000000i64)"));
    assert!(laws.contains("rng.gen_i64_range(i64::MIN, -9223372036854775000i64)"));

    let inv_ret = r#"
core "bad_inv" do
  state :S do
    field :x, :u64, default: 0
    invariant :nope do |s|
      return s.x == 0
    end
  end
end
"#;
    assert_error_code(inv_ret, "E-ZERO-BODY");
}

#[test]
fn supports_fixed_arrays_and_rejects_invalid_bounds_or_dynamic_lists() {
    let src = r#"
core "scale_core", version: "0.1.0" do
  set :profile, :no_std_core
  const :SCALE_MASKS, fixed: [:u16, 5], value: [0x0ab5, 0x0ad5, 0x05ad, 0x05ab, 0x0ab3]
  const :OFFSETS, [:i32, 5], [0, 2, 4, 5, 7]

  state :MaskState do
    field :masks, [:u16, 12]
    field :steps, array: [:i32, 5], default: [0, 2, 4, 5, 7]
  end

  fn :overlap_count, returns: :u32 do
    param :idx, :usize
    param :chord, :u16
    body do |idx, chord|
      mask = SCALE_MASKS[idx]
      (mask & chord).count_ones
    end
  end

  fn :state_mask_at, returns: :u16 do
    param :st, :MaskState
    param :idx, :usize
    body do |st, idx|
      if idx < st.masks.len
        st.masks[idx]
      else
        0
      end
    end
  end

  fn :make_triad, returns: [:u16, 3] do
    param :root, :u16
    body do |root|
      [root, root + 4, root + 7]
    end
  end
end
"#;
    let files = ZeroCoreDomain.emit("scale.rbst", src).expect("scale_core compiles");
    let lib = files.get("src/lib.rs").expect("lib.rs");
    assert!(lib.contains("pub const SCALE_MASKS: [u16; 5] = [2741u16, 2773u16, 1453u16, 1451u16, 2739u16];"));
    assert!(lib.contains("pub const OFFSETS: [i32; 5] = [0i32, 2i32, 4i32, 5i32, 7i32];"));
    assert!(lib.contains("#[derive(Debug, Clone, Copy, PartialEq, Eq)]"));
    assert!(lib.contains("pub masks: [u16; 12],"));
    assert!(lib.contains("masks: [0u16; 12],"));
    assert!(lib.contains("SCALE_MASKS[idx as usize]"));
    assert!(lib.contains("st.masks.len()"));
    assert!(lib.contains("[root, root + 4, root + 7]"));

    // 1-element dynamic lists remain refused with E-ZERO-NO-ALLOC
    for bad_alloc in ["[:u8]", "[:string]", "[:string, 4]"] {
        let s = format!("core \"bad\" do\n  state :S do\n    field :x, {bad_alloc}\n  end\nend\n");
        assert_error_code(&s, "E-ZERO-NO-ALLOC");
    }
    // Bad fixed-array bounds and nested arrays refused with E-ZERO-BAD-BOUNDS
    let bad_bounds = [
        "core \"bad\" do\n  state :S do\n    field :x, [:u16, 0]\n  end\nend\n",
        "core \"bad\" do\n  state :S do\n    field :x, [:u16, 4097]\n  end\nend\n",
        "core \"bad\" do\n  state :S do\n    field :x, fixed: [[:u8], 4]\n  end\nend\n",
        "core \"bad\" do\n  const :BAD, fixed: [:u16, 3], value: [1, 2]\nend\n",
        "core \"bad\" do\n  const :OVER, fixed: [:u8, 2], value: [0, 300]\nend\n",
    ];
    for s in bad_bounds {
        assert_error_code(s, "E-ZERO-BAD-BOUNDS");
    }
}

#[test]
fn supports_bounded_fold_and_refuses_unbounded_or_non_literal_bounds() {
    let src = r#"
core "fold_core", version: "0.1.0" do
  fn :sum_excl, returns: :u32 do
    param :arr, [:u32, 12]
    body do |arr|
      (0...12).fold(0.to_u32) { |acc, i| acc + arr[i] }
    end
  end

  fn :sum_incl, returns: :u32 do
    body do
      (1..4).fold(0.to_u32) { |acc, i| acc + i.to_u32 }
    end
  end
end
"#;
    let files = ZeroCoreDomain.emit("fold.rbst", src).expect("fold_core compiles");
    let lib = files.get("src/lib.rs").expect("lib.rs");
    assert!(lib.contains("let mut acc = 0 as u32;"));
    assert!(lib.contains("while i < 12usize"));
    assert!(lib.contains("while i <= 4usize"));

    // Non-literal range bound -> E-ZERO-BODY
    let non_lit = r#"
core "bad_fold" do
  fn :f, returns: :u32 do
    param :n, :usize
    body do |n|
      (0...n).fold(0.to_u32) { |acc, i| acc + i.to_u32 }
    end
  end
end
"#;
    assert_error_code(non_lit, "E-ZERO-BODY");

    // Iteration count > 4096 -> E-ZERO-BAD-BOUNDS
    let too_big = r#"
core "bad_fold" do
  fn :f, returns: :u32 do
    body do
      (0...4097).fold(0.to_u32) { |acc, i| acc + i.to_u32 }
    end
  end
end
"#;
    assert_error_code(too_big, "E-ZERO-BAD-BOUNDS");

    // Reversed bounds hi < lo -> E-ZERO-BAD-BOUNDS
    let reversed = r#"
core "bad_fold" do
  fn :f, returns: :u32 do
    body do
      (5...2).fold(0.to_u32) { |acc, i| acc + i.to_u32 }
    end
  end
end
"#;
    assert_error_code(reversed, "E-ZERO-BAD-BOUNDS");

    // Other block methods (e.g. .each) still refused with E-ZERO-BODY
    let other_blk = r#"
core "bad_each" do
  fn :f, returns: :u32 do
    body do
      (0...4).each { |i| i }
    end
  end
end
"#;
    assert_error_code(other_blk, "E-ZERO-BODY");
}

#[test]
fn opt_in_float_and_math_fail_closed_by_default_and_emit_no_std_math() {
    // Without set :float, :allow, Math::PI / Math.sin / .sin / .to_f64 fail with E-ZERO-NO-FLOAT
    for body_expr in ["Math::PI", "Math.sin(1)", "x.sin", "x.to_f64"] {
        let src = format!(
            "core \"no_float\" do\n  fn :f, returns: :u64 do\n    param :x, :u64\n    body do |x|\n      {body_expr}\n    end\n  end\nend\n"
        );
        assert_error_code(&src, "E-ZERO-NO-FLOAT");
    }

    // With set :float, :deny or :off, floats remain refused
    let denied = r#"
core "denied_float" do
  set :float, :deny
  state :S do
    field :x, :f64
  end
end
"#;
    assert_error_code(denied, "E-ZERO-NO-FLOAT");

    // With set :float, :allow, float state omits Eq while integer state keeps Eq
    let allowed = r#"
core "float_states" do
  set :float, :allow
  state :IntState do
    field :n, :u32
  end
  state :FloatState do
    field :bins, [:f64, 12]
    field :gain, :f32, default: 0.5
  end
end
"#;
    let files = ZeroCoreDomain.emit("float_states.rbst", allowed).expect("compiles");
    let lib = files.get("src/lib.rs").expect("lib.rs");
    assert!(lib.contains("#[derive(Debug, Clone, Copy, PartialEq, Eq)]\npub struct IntState"));
    assert!(lib.contains("#[derive(Debug, Clone, Copy, PartialEq)]\npub struct FloatState"));
    assert!(!lib.contains("mod __r2r_math"), "math module only emitted when math is used");
}

#[test]
fn live_rustc_no_std_smoke_trig_accuracy_masks_and_12pt_dft() {
    let spec = r#"
core "music_dsp", version: "0.1.0" do
  set :profile, :no_std_core
  set :float, :allow

  const :SCALE_MASKS, fixed: [:u16, 5], value: [0x0ab5, 0x0ad5, 0x05ad, 0x05ab, 0x0ab3]

  state :PitchProfile do
    field :weights, [:f64, 12]
    field :scale_idx, :usize, default: 0, min: 0, max: 4
  end

  fn :scale_overlap, returns: :u32 do
    param :scale_idx, :usize
    param :chord_mask, :u16
    body do |scale_idx, chord_mask|
      (SCALE_MASKS[scale_idx] & chord_mask).count_ones
    end
  end

  fn :trig_sin, returns: :f64 do
    param :x, :f64
    body do |x|
      x.sin
    end
  end

  fn :trig_cos, returns: :f64 do
    param :x, :f64
    body do |x|
      Math.cos(x)
    end
  end

  fn :trig_sqrt, returns: :f64 do
    param :x, :f64
    body do |x|
      x.sqrt
    end
  end

  fn :trig_atan2, returns: :f64 do
    param :y, :f64
    param :x, :f64
    body do |y, x|
      Math.atan2(y, x)
    end
  end

  fn :trig_abs, returns: :f64 do
    param :x, :f64
    body do |x|
      x.abs
    end
  end

  fn :dft12_mag, returns: :f64 do
    param :weights, [:f64, 12]
    param :k, :usize
    body do |weights, k|
      re = (0...12).fold(0.0) do |acc, i|
        angle = Math::TAU * k.to_f64 * i.to_f64 / 12.0
        acc + weights[i] * angle.cos
      end
      im = (0...12).fold(0.0) do |acc, i|
        angle = Math::TAU * k.to_f64 * i.to_f64 / 12.0
        acc - weights[i] * angle.sin
      end
      (re * re + im * im).sqrt
    end
  end

  law :pythagorean_identity, cases: 32 do
    forall :theta, :f64
    body do |theta|
      s = theta.sin
      c = theta.cos
      err = (s * s + c * c - 1.0).abs
      err < 0.00000000001
    end
  end
end
"#;
    let files = ZeroCoreDomain.emit("music_dsp.rbst", spec).expect("music_dsp compiles");
    let lib_rs = files.get("src/lib.rs").expect("lib.rs");
    let laws_rs = files.get("tests/laws.rs").expect("laws.rs");
    assert!(lib_rs.contains("pub mod __r2r_math"));
    assert!(lib_rs.contains("#![no_std]"));
    assert!(lib_rs.contains("#![forbid(unsafe_code)]"));

    let dir = std::env::temp_dir().join(format!("r2r_zero_m2_smoke_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("create temp dir");
    let lib_path = dir.join("lib.rs");
    let laws_path = dir.join("laws.rs");
    let driver_path = dir.join("smoke_driver.rs");
    let rlib_path = dir.join("libmusic_dsp.rlib");
    let smoke_bin = dir.join("smoke_bin");
    let laws_bin = dir.join("laws_bin");

    std::fs::write(&lib_path, lib_rs).expect("write lib.rs");
    std::fs::write(&laws_path, laws_rs).expect("write laws.rs");

    let driver_src = r#"
#[test]
fn verify_trig_accuracy_and_dft() {
    use std::f64::consts::PI;
    let angles = [
        0.0, PI / 6.0, PI / 4.0, PI / 2.0, PI, -PI / 3.0,
        -2.5, 3.7, 100.0, -100.0, 100_000.0, -100_000.0, 1_000_000.0, -1_000_000.0,
    ];
    for x in angles {
        let s_err = (music_dsp::trig_sin(x) - x.sin()).abs();
        let c_err = (music_dsp::trig_cos(x) - x.cos()).abs();
        assert!(s_err < 1e-11, "sin({x}) err={s_err}");
        assert!(c_err < 1e-11, "cos({x}) err={c_err}");
    }
    for x in [0.0, 1e-310, 1e-10, 0.25, 1.0, 2.0, 3.0, 144.0, 1e12] {
        let q = music_dsp::trig_sqrt(x);
        let r = x.sqrt();
        let err = if r == 0.0 { q.abs() } else { ((q - r) / r).abs() };
        assert!(err < 1e-14, "sqrt({x}) got={q} ref={r} rel_err={err}");
    }
    assert!(music_dsp::trig_sqrt(-1.0).is_nan());

    let pairs = [
        (0.0, 1.0), (1.0, 0.0), (-1.0, 0.0), (0.0, -1.0),
        (1.0, 1.0), (1.0, -1.0), (-1.0, 1.0), (-1.0, -1.0),
        (0.3, 1.7), (-2.4, 0.5), (5.0, -12.0), (-0.01, -99.0),
    ];
    for (y, x) in pairs {
        let a_err = (music_dsp::trig_atan2(y, x) - y.atan2(x)).abs();
        assert!(a_err < 1e-11, "atan2({y}, {x}) err={a_err}");
    }
    assert_eq!(music_dsp::trig_abs(-3.25), 3.25);

    // Bitwise mask overlap: C-major triad {0, 4, 7} -> bits 0, 4, 7 = 0x0091
    // SCALE_MASKS[0] = 0x0ab5 (major scale: {0,2,4,5,7,9,11}) -> overlap = 3
    let c_major_mask: u16 = (1u16 << 0) | (1u16 << 4) | (1u16 << 7);
    assert_eq!(music_dsp::scale_overlap(0, c_major_mask), 3);

    // 12-point DFT magnitude on C-major triad [0, 4, 7]
    let c_major: [f64; 12] = [1.0, 0.0, 0.0, 0.0, 1.0, 0.0, 0.0, 1.0, 0.0, 0.0, 0.0, 0.0];
    assert!((music_dsp::dft12_mag(c_major, 0) - 3.0).abs() < 1e-12);
    for k in 0..12usize {
        let got = music_dsp::dft12_mag(c_major, k);
        let mut re = 0.0f64;
        let mut im = 0.0f64;
        for i in 0..12usize {
            let ang = std::f64::consts::TAU * (k as f64) * (i as f64) / 12.0;
            re += c_major[i] * ang.cos();
            im -= c_major[i] * ang.sin();
        }
        let expected = (re * re + im * im).sqrt();
        assert!((got - expected).abs() < 1e-11, "dft bin {k}: got={got} expected={expected}");
    }
}
"#;
    std::fs::write(&driver_path, driver_src).expect("write smoke_driver.rs");

    // 1. Compile emitted #![no_std] crate with -D warnings
    let out_lib = std::process::Command::new("rustc")
        .args(["--edition", "2021", "--crate-type", "lib", "--crate-name", "music_dsp", "-D", "warnings"])
        .arg(&lib_path)
        .arg("-o")
        .arg(&rlib_path)
        .output()
        .expect("invoke rustc on emitted lib.rs");
    assert!(
        out_lib.status.success(),
        "emitted #![no_std] lib.rs failed to compile with -D warnings:\n{}\n---lib.rs---\n{}",
        String::from_utf8_lossy(&out_lib.stderr),
        lib_rs
    );

    // 2. Compile & run smoke driver with --test -D warnings
    let out_drv = std::process::Command::new("rustc")
        .args(["--edition", "2021", "--test", "-D", "warnings"])
        .arg(&driver_path)
        .arg("--extern")
        .arg(format!("music_dsp={}", rlib_path.display()))
        .arg("-o")
        .arg(&smoke_bin)
        .output()
        .expect("invoke rustc on smoke_driver.rs");
    assert!(
        out_drv.status.success(),
        "smoke_driver.rs failed to compile:\n{}",
        String::from_utf8_lossy(&out_drv.stderr)
    );
    let run_drv = std::process::Command::new(&smoke_bin).output().expect("run smoke_bin");
    assert!(
        run_drv.status.success(),
        "smoke_bin failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&run_drv.stdout),
        String::from_utf8_lossy(&run_drv.stderr)
    );

    // 3. Compile & run emitted tests/laws.rs with --test -D warnings
    let out_laws = std::process::Command::new("rustc")
        .args(["--edition", "2021", "--test", "-D", "warnings"])
        .arg(&laws_path)
        .arg("--extern")
        .arg(format!("music_dsp={}", rlib_path.display()))
        .arg("-o")
        .arg(&laws_bin)
        .output()
        .expect("invoke rustc on emitted laws.rs");
    assert!(
        out_laws.status.success(),
        "emitted laws.rs failed to compile with -D warnings:\n{}\n---laws.rs---\n{}",
        String::from_utf8_lossy(&out_laws.stderr),
        laws_rs
    );
    let run_laws = std::process::Command::new(&laws_bin).output().expect("run laws_bin");
    assert!(
        run_laws.status.success(),
        "emitted laws_bin failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&run_laws.stdout),
        String::from_utf8_lossy(&run_laws.stderr)
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn refuses_f32_overflow_literal_and_inclusive_u32_max_fold() {
    let f32_overflow = r#"
core "f32_oob" do
  set :float, :allow
  const :BIG, :f32, 1e40
end
"#;
    assert_error_code(f32_overflow, "E-ZERO-BAD-BOUNDS");

    let fold_u32_max = r#"
core "fold_oob" do
  fn :spin, returns: :u32 do
    body do
      (4294967295..4294967295).fold(0.to_u32) { |acc, _i| acc + 1 }
    end
  end
end
"#;
    assert_error_code(fold_u32_max, "E-ZERO-BAD-BOUNDS");
}

#[test]
fn kani_module_discloses_assumptions_emits_cover_and_compiles_under_cfg_kani() {
    let spec = r#"
core "kani_oracle_core", version: "0.1.0" do
  set :profile, :no_std_core
  set :float, :allow

  enum :Mode, variants: [:idle, :run]
  bitflags :Flags, flags: [:read, :write]

  state :Gauge do
    field :level, :u32, default: 0, min: 0, max: 100
    field :mode, :Mode, default: :idle
    invariant :bounded do |s|
      s.level <= 100
    end
  end

  step :set_level, state: :Gauge, returns: :u32 do
    param :next_level, :u32, min: 1, max: 100
    body do |state, next_level|
      state.level = next_level
      state.level
    end
  end

  law :flags_and_float_finite, cases: 8 do
    forall :x, :f64
    forall :m, :Mode
    forall :fl, :Flags
    forall :n, :u32, min: 1, max: 50
    body do |x, m, fl, n|
      (m == Mode::Idle || m == Mode::Run) && (fl.intersect(Flags::ALL).bits() == fl.bits()) && (x + 0.0 == x) && n >= 1 && n <= 50
    end
  end
end
"#;
    let files = ZeroCoreDomain.emit("kani_oracle_core.rbst", spec).expect("emit ok");
    let lib = files.get("src/lib.rs").expect("src/lib.rs");
    for needle in [
        "// r2r-kani-assumption:",
        "enum Mode variant idx < 2",
        "bitflags Flags masked to Flags::ALL.bits()",
        "state Gauge assumes check_invariants()",
        "u32 bounded by min=1",
        "u32 bounded by max=100",
        "f64 is_finite()",
        "kani::cover!(true, \"non-vacuous kani harness proof_step_gauge_set_level\")",
        "kani::cover!(true, \"non-vacuous kani harness proof_law_flags_and_float_finite\")",
    ] {
        assert!(lib.contains(needle), "missing `{needle}` in emitted src/lib.rs");
    }

    let kdir = std::env::temp_dir().join(format!("r2r_zero_kani_oracle_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&kdir);
    std::fs::create_dir_all(&kdir).expect("create kdir");
    let proc_rs = kdir.join("kani_proc.rs");
    let proc_so = kdir.join(format!("{}kani_proc{}", std::env::consts::DLL_PREFIX, std::env::consts::DLL_SUFFIX));
    std::fs::write(&proc_rs, "extern crate proc_macro;\nuse proc_macro::TokenStream;\n#[proc_macro_attribute]\npub fn proof(_attr: TokenStream, item: TokenStream) -> TokenStream { format!(\"#[allow(dead_code)] {item}\").parse().unwrap() }\n").unwrap();
    assert!(std::process::Command::new("rustc").args(["--crate-type", "proc-macro", "--edition", "2021", "--crate-name", "kani_proc", "-o"]).arg(&proc_so).arg(&proc_rs).output().unwrap().status.success());
    let kani_shim = kdir.join("kani.rs");
    let kani_rlib = kdir.join("libkani.rlib");
    std::fs::write(&kani_shim, "#![no_std]\npub use kani_proc::proof;\npub fn any<T: Default>() -> T { T::default() }\npub fn assume(_cond: bool) {}\n#[macro_export] macro_rules! cover { ($cond:expr $(, $($rest:tt)*)?) => {{ let _: bool = $cond; }}; }\n").unwrap();
    assert!(std::process::Command::new("rustc").args(["--crate-type", "lib", "--edition", "2021", "--crate-name", "kani", "--extern"]).arg(format!("kani_proc={}", proc_so.display())).arg("-o").arg(&kani_rlib).arg(&kani_shim).output().unwrap().status.success());

    let lib_rs = kdir.join("lib.rs");
    let out_rlib = kdir.join("libkani_oracle_core.rlib");
    std::fs::write(&lib_rs, lib).unwrap();
    let out = std::process::Command::new("rustc")
        .args(["--crate-type", "lib", "--edition", "2021", "--cfg", "kani", "-D", "warnings", "--extern"])
        .arg(format!("kani={}", kani_rlib.display()))
        .arg("-L").arg(&kdir)
        .arg("-o").arg(&out_rlib)
        .arg(&lib_rs)
        .output()
        .unwrap();
    let _ = std::fs::remove_dir_all(&kdir);
    assert!(out.status.success(), "--cfg kani rustc failed:\n{}", String::from_utf8_lossy(&out.stderr));
}
