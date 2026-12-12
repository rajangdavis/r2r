//! Tier-0 (`r2r-ir` evaluator) <-> Tier-1 (compiled `rustc` binary) differential equivalence tests.

use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

use r2r_core::Domain;
use r2r_ir::{
    eval_fn, eval_module_laws, eval_state_invariants, eval_state_new, eval_state_step, ir_digest,
    validate_module, EvalConfig, EvalError, IrValue, SplitMix64, DEFAULT_LAW_SEED,
};
use r2r_zero_dsl::{lower_to_ir, ZeroCoreDomain};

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

const ORACLE_SPEC: &str = r#"
core "vault_oracle", version: "0.1.0" do
  set :profile, :no_std_core
  set :rust, :none

  const :CAP, :u64, 1_000_000
  const :BASE_BONUS, :u64, 7

  enum :Mode, variants: [:idle, :running, :paused]

  state :Vault do
    field :balance, :u64, default: 10, min: 0, max: 1_000_000
    field :ops, :u32, default: 0
    field :mode, :Mode, default: :idle
    field :slots, [:u64, 4]
    invariant :cap_holds do |v|
      v.balance <= CAP
    end
  end

  step :deposit, state: :Vault, returns: :u64 do
    param :amount, :u64, min: 1, max: 200_000
    param :slot_idx, :u8, min: 0, max: 3
    param :pause, :bool
    body do |v, amount, slot_idx, pause|
      added = amount + BASE_BONUS
      candidate = v.balance.saturating_add(added)
      if candidate > CAP
        v.balance = CAP
      else
        v.balance = candidate
      end
      v.ops = v.ops.saturating_add(1)
      v.slots[slot_idx] = added
      if pause
        v.mode = Mode::Paused
      elsif v.balance >= 100_000
        v.mode = Mode::Running
      else
        v.mode = Mode::Idle
      end
      v.balance
    end
  end

  fn :score_fold, returns: :u64 do
    param :arr, [:u64, 4]
    param :weight, :u32
    body do |arr, weight|
      w = weight.to_u64
      total = (0...4).fold(0.to_u64) do |acc, i|
        idx_scale = (i + 1).to_u64
        term = arr[i].saturating_mul(idx_scale)
        acc.saturating_add(term)
      end
      bonus = if w == 0
        1
      elsif w < 50
        w * 2
      else
        w.checked_add(10).unwrap_or(100)
      end
      total.saturating_add(bonus)
    end
  end

  law :vault_invariants_and_score, cases: 1000 do
    forall :amount, :u64, min: 1, max: 200_000
    forall :slot_idx, :u8, min: 0, max: 3
    forall :pause, :bool
    forall :weight, :u32, min: 0, max: 100
    body do |amount, slot_idx, pause, weight|
      v = Vault.new
      bal = v.deposit(amount, slot_idx, pause)
      s = score_fold(v.slots, weight)
      bal <= CAP && v.ops == 1 && s >= amount
    end
  end
end
"#;

const OVERFLOW_SPEC: &str = r#"
core "overflow_probe", version: "0.1.0" do
  set :profile, :no_std_core
  set :rust, :none

  fn :add_checked, returns: :u64 do
    param :a, :u64
    param :b, :u64
    body do |a, b|
      a + b
    end
  end

  fn :div_checked, returns: :i64 do
    param :a, :i64
    param :b, :i64
    body do |a, b|
      a / b
    end
  end
end
"#;

const BUGGY_LAW_SPEC: &str = r#"
core "shrink_probe", version: "0.1.0" do
  set :profile, :no_std_core
  set :rust, :none
  const :LIMIT, :u64, 50

  law :must_be_small, cases: 128 do
    forall :x, :u64, min: 0, max: 1000
    body do |x|
      x < LIMIT
    end
  end
end
"#;

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(prefix: &str) -> Self {
        static SEQ: AtomicU64 = AtomicU64::new(0);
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

#[test]
fn ledger_core_lowers_and_passes_tier0_laws() {
    let m1 = lower_to_ir("ledger_core.rbst", LEDGER_CORE_SPEC).expect("lower_to_ir ledger_core");
    let m2 = lower_to_ir("ledger_core.rbst", LEDGER_CORE_SPEC).expect("lower_to_ir second pass");

    assert!(m1.no_std);
    assert_eq!(m1.domain, "core");
    assert_eq!(m1.name, "ledger_core");
    validate_module(&m1).expect("validate_module");
    assert_eq!(ir_digest(&m1), ir_digest(&m2), "ir_digest must be deterministic");

    let report = eval_module_laws(&m1, DEFAULT_LAW_SEED, None, &EvalConfig::default());
    assert!(report.passed, "expected ledger_core laws to pass: {report:?}");
    assert_eq!(report.states_checked.len(), 1);
    assert!(report.states_checked[0].passed);
    assert_eq!(report.laws.len(), 1);
    assert_eq!(report.laws[0].name, "credit_monotonic");
    assert_eq!(report.laws[0].cases_tested, 64);
    assert!(report.laws[0].passed);
}

#[test]
fn differential_oracle_1000_vectors_tier0_vs_tier1() {
    let cfg = EvalConfig::default();
    let ir_mod = lower_to_ir("vault_oracle.rbst", ORACLE_SPEC).expect("lower_to_ir vault_oracle");
    validate_module(&ir_mod).expect("validate_module vault_oracle");

    let law_report = eval_module_laws(&ir_mod, DEFAULT_LAW_SEED, None, &cfg);
    assert!(law_report.passed, "Tier-0 1000-case law should pass: {law_report:?}");
    assert_eq!(law_report.laws[0].cases_tested, 1000);

    // Emit Tier-1 Rust crate and compile directly with rustc (zero Cargo / zero network).
    let files = ZeroCoreDomain.emit("vault_oracle.rbst", ORACLE_SPEC).expect("emit vault_oracle");
    let lib_rs = files.get("src/lib.rs").expect("src/lib.rs emitted");

    let tmp = TempDirGuard::new("r2r_tier0_diff");
    let lib_path = tmp.0.join("lib.rs");
    let rlib_path = tmp.0.join("libvault_oracle.rlib");
    let oracle_src_path = tmp.0.join("diff_oracle.rs");
    let oracle_bin_path = tmp.0.join("diff_oracle");

    fs::write(&lib_path, lib_rs).expect("write lib.rs");
    fs::write(&oracle_src_path, TIER1_ORACLE_HARNESS).expect("write diff_oracle.rs");

    let compile_lib = Command::new("rustc")
        .args(["--edition", "2021", "--crate-type", "lib", "--crate-name", "vault_oracle", "-C", "overflow-checks=on"])
        .arg(&lib_path)
        .arg("-o")
        .arg(&rlib_path)
        .output()
        .expect("spawn rustc for lib");
    assert!(
        compile_lib.status.success(),
        "rustc lib failed:\n{}",
        String::from_utf8_lossy(&compile_lib.stderr)
    );

    let compile_bin = Command::new("rustc")
        .args(["--edition", "2021", "-C", "overflow-checks=on", "--extern"])
        .arg(format!("vault_oracle={}", rlib_path.display()))
        .arg(&oracle_src_path)
        .arg("-o")
        .arg(&oracle_bin_path)
        .output()
        .expect("spawn rustc for oracle");
    assert!(
        compile_bin.status.success(),
        "rustc oracle failed:\n{}",
        String::from_utf8_lossy(&compile_bin.stderr)
    );

    let run_out = Command::new(&oracle_bin_path).output().expect("run diff_oracle");
    assert!(
        run_out.status.success(),
        "diff_oracle exited with error:\n{}",
        String::from_utf8_lossy(&run_out.stderr)
    );
    let tier1_lines: Vec<String> = String::from_utf8(run_out.stdout)
        .expect("utf8 stdout")
        .lines()
        .map(String::from)
        .collect();
    assert_eq!(tier1_lines.len(), 1000, "expected 1000 Tier-1 oracle lines");

    // Evaluate the exact same 1,000 vectors in Tier-0 via r2r_ir evaluator.
    let mut rng = SplitMix64::new(DEFAULT_LAW_SEED);
    let mut tier0_lines = Vec::with_capacity(1000);
    for i in 0..1000u32 {
        let amount = rng.gen_u64_range(1, 200_000);
        let slot_idx = rng.gen_u64_range(0, 3) as u8;
        let pause = rng.gen_bool();
        let arr_vals = [
            rng.gen_u64_range(0, 10_000),
            rng.gen_u64_range(0, 10_000),
            rng.gen_u64_range(0, 10_000),
            rng.gen_u64_range(0, 10_000),
        ];
        let weight = rng.gen_u64_range(0, 100) as u32;

        let mut state = eval_state_new(&ir_mod, "Vault", &cfg).expect("eval_state_new");
        let dep_ret = eval_state_step(
            &ir_mod,
            &mut state,
            "deposit",
            vec![IrValue::U64(amount), IrValue::U8(slot_idx), IrValue::Bool(pause)],
            &cfg,
        )
        .expect("eval_state_step deposit");
        let inv_ok = eval_state_invariants(&ir_mod, "Vault", &state, &cfg).expect("eval_state_invariants");
        let arr_ir = IrValue::Array(arr_vals.iter().map(|&x| IrValue::U64(x)).collect());
        let score = eval_fn(&ir_mod, "score_fold", vec![arr_ir, IrValue::U32(weight)], &cfg)
            .expect("eval_fn score_fold");

        let IrValue::U64(ret_u64) = dep_ret else { panic!("expected u64 dep_ret") };
        let IrValue::U64(score_u64) = score else { panic!("expected u64 score") };
        let IrValue::Struct { fields, .. } = &state else { panic!("expected Struct state") };
        let IrValue::U64(bal) = fields["balance"] else { panic!("expected u64 balance") };
        let IrValue::U32(ops) = fields["ops"] else { panic!("expected u32 ops") };
        let mode_str = match &fields["mode"] {
            IrValue::Enum { variant, .. } => variant.as_str(),
            other => panic!("expected Enum mode, got {other}"),
        };
        let slots = match &fields["slots"] {
            IrValue::Array(items) => items
                .iter()
                .map(|v| match v {
                    IrValue::U64(x) => *x,
                    other => panic!("expected u64 slot, got {other}"),
                })
                .collect::<Vec<_>>(),
            other => panic!("expected Array slots, got {other}"),
        };

        tier0_lines.push(format!(
            "{i}:{ret_u64}:{bal}:{ops}:{mode_str}:{},{},{},{}:{inv_ok}:{score_u64}",
            slots[0], slots[1], slots[2], slots[3]
        ));
    }

    for (idx, (t0, t1)) in tier0_lines.iter().zip(tier1_lines.iter()).enumerate() {
        assert_eq!(t0, t1, "Tier-0 vs Tier-1 mismatch at vector {idx}");
    }
}

#[test]
fn checked_overflow_and_failing_law_shrinker_parity() {
    let cfg = EvalConfig::default();

    let ov_mod = lower_to_ir("overflow_probe.rbst", OVERFLOW_SPEC).expect("lower overflow_probe");
    assert_eq!(
        eval_fn(&ov_mod, "add_checked", vec![IrValue::U64(u64::MAX), IrValue::U64(1)], &cfg),
        Err(EvalError::ArithmeticOverflow { op: "add" })
    );
    assert_eq!(
        eval_fn(&ov_mod, "div_checked", vec![IrValue::I64(i64::MIN), IrValue::I64(-1)], &cfg),
        Err(EvalError::ArithmeticOverflow { op: "div" })
    );
    assert_eq!(
        eval_fn(&ov_mod, "div_checked", vec![IrValue::I64(10), IrValue::I64(0)], &cfg),
        Err(EvalError::DivisionByZero)
    );

    let bug_mod = lower_to_ir("shrink_probe.rbst", BUGGY_LAW_SPEC).expect("lower shrink_probe");
    let r1 = eval_module_laws(&bug_mod, DEFAULT_LAW_SEED, None, &cfg);
    let r2 = eval_module_laws(&bug_mod, DEFAULT_LAW_SEED, None, &cfg);
    assert!(!r1.passed, "deliberately buggy law must fail in Tier-0");
    let f1 = r1.laws[0].failure.as_ref().expect("expected shrunk failure");
    let f2 = r2.laws[0].failure.as_ref().expect("expected deterministic shrunk failure");
    assert_eq!(f1.shrunk_args, f2.shrunk_args, "shrinker must be deterministic");
    assert_eq!(f1.shrunk_args, vec![("x".to_string(), "50u64".to_string())]);
}

const TIER1_ORACLE_HARNESS: &str = r#"
use vault_oracle::{score_fold, Mode, Vault};

struct SplitMix64(u64);
impl SplitMix64 {
    fn new(seed: u64) -> Self { Self(seed) }
    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }
    fn gen_bool(&mut self) -> bool { (self.next_u64() & 1) == 1 }
    fn gen_u64_range(&mut self, lo: u64, hi: u64) -> u64 {
        if lo >= hi { return lo; }
        let span = u128::from(hi) - u128::from(lo) + 1;
        lo + (u128::from(self.next_u64()) % span) as u64
    }
}

fn main() {
    let mut rng = SplitMix64::new(0x5A30_C0DE_0000_0001);
    for i in 0..1000u32 {
        let amount = rng.gen_u64_range(1, 200_000);
        let slot_idx = rng.gen_u64_range(0, 3) as u8;
        let pause = rng.gen_bool();
        let arr = [
            rng.gen_u64_range(0, 10_000),
            rng.gen_u64_range(0, 10_000),
            rng.gen_u64_range(0, 10_000),
            rng.gen_u64_range(0, 10_000),
        ];
        let weight = rng.gen_u64_range(0, 100) as u32;

        let mut v = Vault::new();
        let dep_ret = v.deposit(amount, slot_idx, pause);
        let inv_ok = v.check_invariants();
        let score = score_fold(arr, weight);
        let mode_str = match v.mode {
            Mode::Idle => "Idle",
            Mode::Running => "Running",
            Mode::Paused => "Paused",
        };
        println!(
            "{i}:{dep_ret}:{}:{}:{mode_str}:{},{},{},{}:{inv_ok}:{score}",
            v.balance, v.ops, v.slots[0], v.slots[1], v.slots[2], v.slots[3]
        );
    }
}
"#;
